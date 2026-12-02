"""
Advanced permissioned blood-bank ledger.

Features
  * Proof-of-Work mining with configurable difficulty
  * Merkle root per block (tamper-evident transaction sets)
  * HMAC-signed transactions (authority signature)
  * Privacy: only keyed hashes (HMAC-SHA256) of donor/patient/requester IDs are stored; no free text,
    no age and no disease go on the ledger (an immutable ledger cannot honour erasure requests)
  * Inventory is DERIVED by replaying the ledger (no separate table that can disagree with it)
  * FIFO allocation, 42-day shelf life, ABO/Rh compatibility fallback for emergencies
  * Double-issue prevention (a unit can only be allocated once)
  * Full chain validation with a precise error report
  * Thread-safe, atomic JSON persistence, corruption backup

Honest scope: this is a single-node, permissioned ledger (not Ethereum). It detects
tampering; it does not provide distributed consensus.
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

BLOOD_GROUPS = ["O+", "O-", "A+", "A-", "B+", "B-", "AB+", "AB-"]
SHELF_LIFE_DAYS = 42            # red blood cells
LOW_STOCK_ML = 1000             # dashboard alert threshold per group
PRIORITY_ORDER = {"Emergency": 0, "Urgent": 1, "Normal": 2}
MIN_DONATION_ML, MAX_DONATION_ML = 200, 600
# Coarse categories only: free-text medical reasons must never be written to an immutable ledger
REASON_CATEGORIES = ["Surgery", "Accident / trauma", "Anaemia", "Cancer treatment", "Childbirth", "Other"]

# recipient -> donor groups that can safely give to them (best match first)
COMPATIBLE_DONORS = {
    "O-":  ["O-"],
    "O+":  ["O+", "O-"],
    "A-":  ["A-", "O-"],
    "A+":  ["A+", "A-", "O+", "O-"],
    "B-":  ["B-", "O-"],
    "B+":  ["B+", "B-", "O+", "O-"],
    "AB-": ["AB-", "A-", "B-", "O-"],
    "AB+": ["AB+", "AB-", "A+", "A-", "B+", "B-", "O+", "O-"],
}


class LedgerError(Exception):
    """Base class for ledger errors."""


class InsufficientStock(LedgerError):
    pass


class InvalidOperation(LedgerError):
    pass


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.isoformat(timespec="seconds")


def _load_or_create_key(path):
    """Random ledger secret kept in a local file (git-ignored) - never hard-coded in source."""
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            key = f.read().strip()
        if key:
            return key.encode()
    key = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key)
    return key.encode()


def merkle_root(tx_hashes):
    if not tx_hashes:
        return _sha256("")
    level = list(tx_hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


class BloodBlockchain:
    def __init__(self, storage_path=None, difficulty=3, secret=None):
        self.storage_path = storage_path or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "blockchain_data.json")
        self.difficulty = int(difficulty)
        # Secret priority: explicit argument > LEDGER_SECRET env var > random key file (auto-created)
        if secret:
            self._secret = secret.encode()
        elif os.environ.get("LEDGER_SECRET"):
            self._secret = os.environ["LEDGER_SECRET"].encode()
        else:
            self._secret = _load_or_create_key(self.storage_path + ".key")
        self._lock = threading.RLock()
        self.chain = []
        self._load()
        if not self.chain:
            self._mine_block([self._make_tx("GENESIS", {"note": "Initial System Block"}, "system")],
                             previous_hash="0")

    # ------------------------------------------------------------------ privacy / signing
    def anonymize(self, identifier):
        """Keyed hash of a donor/patient identifier. Raw IDs never go on the ledger."""
        return hmac.new(self._secret, str(identifier).strip().lower().encode(), hashlib.sha256).hexdigest()

    def _sign(self, body):
        return hmac.new(self._secret, _canonical(body).encode(), hashlib.sha256).hexdigest()

    def _make_tx(self, event_type, payload, actor):
        body = {"tx_id": uuid.uuid4().hex, "event_type": event_type, "payload": payload,
                "actor": actor, "timestamp": _iso(_now())}
        tx = dict(body)
        tx["signature"] = self._sign(body)
        return tx

    @staticmethod
    def _tx_hash(tx):
        return _sha256(_canonical(tx))

    # ------------------------------------------------------------------ persistence
    def _load(self):
        if not os.path.exists(self.storage_path):
            return
        try:
            with open(self.storage_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            self._backup("corrupt")
            return
        if isinstance(data, list) and (not data or "transactions" in data[0]):
            self.chain = data
        else:                                   # old v1 schema: keep it, start a fresh v2 ledger
            self._backup("legacy")

    def _backup(self, label):
        try:
            shutil.copy2(self.storage_path, f"{self.storage_path}.{label}-{int(time.time())}")
        except OSError:
            pass
        self.chain = []

    def _save(self):
        tmp = self.storage_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.chain, f, indent=2)
        os.replace(tmp, self.storage_path)      # atomic

    # ------------------------------------------------------------------ blocks / mining
    @staticmethod
    def block_hash(block):
        body = {k: v for k, v in block.items() if k != "current_hash"}
        return _sha256(_canonical(body))

    def _mine_block(self, transactions, previous_hash=None):
        with self._lock:
            if previous_hash is None:
                previous_hash = self.chain[-1]["current_hash"]
            block = {
                "index": len(self.chain) + 1,
                "timestamp": _iso(_now()),
                "previous_hash": previous_hash,
                "merkle_root": merkle_root([self._tx_hash(t) for t in transactions]),
                "difficulty": self.difficulty,
                "nonce": 0,
                "transactions": transactions,
            }
            target = "0" * self.difficulty
            while True:
                h = self.block_hash(block)
                if h.startswith(target):
                    break
                block["nonce"] += 1
            block["current_hash"] = h
            self.chain.append(block)
            self._save()
            return block

    def add_event(self, event_type, payload, actor="system"):
        """Record one transaction in its own mined block and return the block."""
        return self._mine_block([self._make_tx(event_type, payload, actor)])

    def add_events(self, events, actor="system"):
        """Record several (event_type, payload) pairs in ONE block (shared Merkle root)."""
        return self._mine_block([self._make_tx(t, p, actor) for t, p in events])

    # ------------------------------------------------------------------ validation
    def is_chain_valid(self):
        """Returns (ok, message). Checks index, links, PoW, Merkle root and signatures."""
        with self._lock:
            for i, b in enumerate(self.chain):
                n = b.get("index")
                if n != i + 1:
                    return False, f"Block {n}: index out of sequence"
                if b.get("current_hash") != self.block_hash(b):
                    return False, f"Block {n}: contents were modified (hash mismatch)"
                if not b["current_hash"].startswith("0" * int(b.get("difficulty", 0))):
                    return False, f"Block {n}: proof-of-work is invalid"
                if i > 0 and b["previous_hash"] != self.chain[i - 1]["current_hash"]:
                    return False, f"Block {n}: link to previous block is broken"
                if i == 0 and b["previous_hash"] != "0":
                    return False, "Block 1: genesis previous_hash must be 0"
                if b["merkle_root"] != merkle_root([self._tx_hash(t) for t in b["transactions"]]):
                    return False, f"Block {n}: Merkle root does not match transactions"
                for t in b["transactions"]:
                    body = {k: v for k, v in t.items() if k != "signature"}
                    if not hmac.compare_digest(t.get("signature", ""), self._sign(body)):
                        return False, f"Block {n}: transaction {t.get('tx_id')} has an invalid signature"
            return True, "Chain is valid"

    # ------------------------------------------------------------------ state (derived from the ledger)
    def _replay(self):
        donations, units, requests = {}, {}, {}
        for b in self.chain:
            for t in b["transactions"]:
                p, et = t["payload"], t["event_type"]
                if et == "DONATION_REQUESTED":
                    donations[p["donation_id"]] = {**p, "status": "PENDING", "requested_at": t["timestamp"]}
                elif et == "DONATION_APPROVED":
                    d = donations[p["donation_id"]]
                    d["status"] = "APPROVED"
                    units[p["unit_id"]] = {
                        "unit_id": p["unit_id"], "donation_id": p["donation_id"],
                        "blood_group": d["blood_group"], "volume_ml": d["volume_ml"],
                        "donor_hash": d["donor_hash"], "collected_at": t["timestamp"],
                        "expires_at": p["expires_at"], "status": "AVAILABLE", "issued_to": None}
                elif et == "DONATION_REJECTED":
                    donations[p["donation_id"]]["status"] = "REJECTED"
                elif et == "REQUEST_CREATED":
                    requests[p["request_id"]] = {**p, "status": "PENDING", "created_at": t["timestamp"],
                                                 "allocated_units": []}
                elif et == "REQUEST_APPROVED":
                    r = requests[p["request_id"]]
                    r["status"] = "APPROVED"
                    r["allocated_units"] = p["unit_ids"]
                    for uid in p["unit_ids"]:
                        units[uid]["status"] = "ISSUED"
                        units[uid]["issued_to"] = p["request_id"]
                elif et == "REQUEST_REJECTED":
                    requests[p["request_id"]]["status"] = "REJECTED"
                    requests[p["request_id"]]["reject_reason"] = p.get("reason", "")
        return donations, units, requests

    def _available_units(self, units, now=None):
        now = now or _now()
        return sorted((u for u in units.values()
                       if u["status"] == "AVAILABLE" and datetime.fromisoformat(u["expires_at"]) > now),
                      key=lambda u: u["expires_at"])          # FIFO: soonest expiry first

    # ------------------------------------------------------------------ domain operations
    def donation_requested(self, donor_id, blood_group, volume_ml, age, disease="None", actor="donor"):
        self._check_group(blood_group)
        volume_ml, age = int(volume_ml), int(age)
        if not MIN_DONATION_ML <= volume_ml <= MAX_DONATION_ML:
            raise InvalidOperation(
                f"Donation volume must be between {MIN_DONATION_ML} and {MAX_DONATION_ML} ml")
        if not 18 <= age <= 65:
            raise InvalidOperation("Donor age must be between 18 and 65")
        if disease and disease.strip().lower() not in ("none", "no", "nil", "na", "n/a", ""):
            raise InvalidOperation("Donor with a reported disease is not eligible; refer to a doctor")
        donation_id = uuid.uuid4().hex[:12]
        self.add_event("DONATION_REQUESTED", {
            "donation_id": donation_id, "donor_hash": self.anonymize(donor_id),
            "blood_group": blood_group, "volume_ml": volume_ml}, actor)
        return donation_id

    def donation_approved(self, donation_id, actor="admin"):
        with self._lock:
            donations, _, _ = self._replay()
            d = donations.get(donation_id)
            if not d:
                raise InvalidOperation("Unknown donation")
            if d["status"] != "PENDING":
                raise InvalidOperation(f"Donation is already {d['status']}")
            unit_id = "UNIT-" + uuid.uuid4().hex[:10].upper()
            expires = _iso(_now() + timedelta(days=SHELF_LIFE_DAYS))
            self.add_event("DONATION_APPROVED", {"donation_id": donation_id, "unit_id": unit_id,
                                                 "expires_at": expires}, actor)
            return unit_id

    def donation_rejected(self, donation_id, reason="", actor="admin"):
        with self._lock:
            donations, _, _ = self._replay()
            d = donations.get(donation_id)
            if not d or d["status"] != "PENDING":
                raise InvalidOperation("Donation is not pending")
            self.add_event("DONATION_REJECTED", {"donation_id": donation_id, "reason": reason}, actor)

    def request_created(self, patient_name, hospital, blood_group, volume_ml, priority="Normal",
                        reason="Other", actor="patient", requester_id=None):
        self._check_group(blood_group)
        volume_ml = int(volume_ml)
        if volume_ml <= 0:
            raise InvalidOperation("Volume must be positive")
        if priority not in PRIORITY_ORDER:
            raise InvalidOperation("Priority must be Emergency, Urgent or Normal")
        if reason not in REASON_CATEGORIES:
            raise InvalidOperation("Reason must be one of: " + ", ".join(REASON_CATEGORIES))
        request_id = uuid.uuid4().hex[:12]
        payload = {"request_id": request_id, "patient_hash": self.anonymize(patient_name),
                   "hospital": hospital, "blood_group": blood_group, "volume_ml": volume_ml,
                   "priority": priority, "reason": reason}
        if requester_id:                       # lets the logged-in user see their own requests later
            payload["requester_hash"] = self.anonymize(requester_id)
        self.add_event("REQUEST_CREATED", payload, actor)
        return request_id

    def request_approved(self, request_id, allow_compatible=False, actor="admin"):
        """Allocate whole units (FIFO) until the requested volume is covered. Atomic and race-safe."""
        with self._lock:
            _, units, requests = self._replay()
            r = requests.get(request_id)
            if not r:
                raise InvalidOperation("Unknown request")
            if r["status"] != "PENDING":
                raise InvalidOperation(f"Request is already {r['status']}")
            groups = COMPATIBLE_DONORS[r["blood_group"]] if allow_compatible else [r["blood_group"]]
            avail = self._available_units(units)
            chosen, total = [], 0
            for g in groups:                                  # exact match first, then compatible
                for u in (x for x in avail if x["blood_group"] == g):
                    if total >= r["volume_ml"]:
                        break
                    chosen.append(u)
                    total += u["volume_ml"]
            if total < r["volume_ml"]:
                have = sum(u["volume_ml"] for u in avail if u["blood_group"] in groups)
                raise InsufficientStock(
                    f"Need {r['volume_ml']} ml of {r['blood_group']}, only {have} ml available"
                    + ("" if allow_compatible else " (compatible groups not allowed)"))
            self.add_event("REQUEST_APPROVED", {
                "request_id": request_id, "unit_ids": [u["unit_id"] for u in chosen],
                "issued_groups": sorted({u["blood_group"] for u in chosen}), "issued_ml": total}, actor)
            return [u["unit_id"] for u in chosen]

    def request_rejected(self, request_id, reason="", actor="admin"):
        with self._lock:
            _, _, requests = self._replay()
            r = requests.get(request_id)
            if not r or r["status"] != "PENDING":
                raise InvalidOperation("Request is not pending")
            self.add_event("REQUEST_REJECTED", {"request_id": request_id, "reason": reason}, actor)

    # ------------------------------------------------------------------ queries / analytics
    def inventory(self):
        """One row per blood group, always all eight, with low-stock flag."""
        with self._lock:
            _, units, _ = self._replay()
            avail = self._available_units(units)
        rows = []
        for g in BLOOD_GROUPS:
            mine = [u for u in avail if u["blood_group"] == g]
            ml = sum(u["volume_ml"] for u in mine)
            rows.append({"group": g, "units": len(mine), "volume_ml": ml, "low": ml < LOW_STOCK_ML})
        return rows

    def expiring_soon(self, days=7):
        with self._lock:
            _, units, _ = self._replay()
        limit = _now() + timedelta(days=days)
        return [u for u in self._available_units(units) if datetime.fromisoformat(u["expires_at"]) <= limit]

    def pending_donations(self):
        with self._lock:
            d, _, _ = self._replay()
        return [x for x in d.values() if x["status"] == "PENDING"]

    def pending_requests(self):
        """Emergency first, then Urgent, then Normal; oldest first inside a priority."""
        with self._lock:
            _, _, r = self._replay()
        return sorted((x for x in r.values() if x["status"] == "PENDING"),
                      key=lambda x: (PRIORITY_ORDER[x["priority"]], x["created_at"]))

    def trace_unit(self, unit_id):
        """Full provenance of one unit: donation -> storage -> issue, with block numbers."""
        trail = []
        with self._lock:
            for b in self.chain:
                for t in b["transactions"]:
                    p = t["payload"]
                    if p.get("unit_id") == unit_id or unit_id in p.get("unit_ids", []):
                        trail.append({"block": b["index"], "time": t["timestamp"],
                                      "event": t["event_type"], "details": p})
        return trail

    def donor_history(self, donor_id):
        h = self.anonymize(donor_id)
        with self._lock:
            return [{"block": b["index"], "time": t["timestamp"], "event": t["event_type"], "details": t["payload"]}
                    for b in self.chain for t in b["transactions"] if t["payload"].get("donor_hash") == h]

    def records_for(self, user_id):
        """A user's OWN donations and requests (matched by keyed hash), newest first, with block numbers."""
        h = self.anonymize(user_id)
        with self._lock:
            donations, units, requests = self._replay()
            block_of = {}
            for b in self.chain:
                for t in b["transactions"]:
                    for key in ("donation_id", "request_id"):
                        if key in t["payload"]:
                            block_of.setdefault((key, t["payload"][key]), b["index"])
            unit_by_donation = {u["donation_id"]: u for u in units.values()}
            my_donations = []
            for d in donations.values():
                if d["donor_hash"] != h:
                    continue
                u = unit_by_donation.get(d["donation_id"])
                my_donations.append({
                    "donation_id": d["donation_id"], "blood_group": d["blood_group"],
                    "volume_ml": d["volume_ml"], "status": d["status"], "requested_at": d["requested_at"],
                    "block": block_of.get(("donation_id", d["donation_id"])),
                    "unit_id": u["unit_id"] if u else "", "unit_status": u["status"] if u else "",
                    "expires_at": u["expires_at"] if u else ""})
            my_requests = [{
                "request_id": r["request_id"], "hospital": r["hospital"], "blood_group": r["blood_group"],
                "volume_ml": r["volume_ml"], "priority": r["priority"], "status": r["status"],
                "created_at": r["created_at"], "units": r["allocated_units"],
                "block": block_of.get(("request_id", r["request_id"]))}
                for r in requests.values() if r.get("requester_hash") == h]
        my_donations.sort(key=lambda x: x["requested_at"], reverse=True)
        my_requests.sort(key=lambda x: x["created_at"], reverse=True)
        return {"donations": my_donations, "requests": my_requests}

    def stats(self):
        ok, msg = self.is_chain_valid()
        with self._lock:
            d, u, r = self._replay()
            return {"blocks": len(self.chain),
                    "transactions": sum(len(b["transactions"]) for b in self.chain),
                    "donations_approved": sum(1 for x in d.values() if x["status"] == "APPROVED"),
                    "requests_fulfilled": sum(1 for x in r.values() if x["status"] == "APPROVED"),
                    "units_issued": sum(1 for x in u.values() if x["status"] == "ISSUED"),
                    "valid": ok, "validation_message": msg}

    @staticmethod
    def _check_group(g):
        if g not in BLOOD_GROUPS:
            raise InvalidOperation(f"Unknown blood group: {g}")


# Global instance (difficulty 3 keeps mining instant for demos; raise it for show-off value)
blood_blockchain = BloodBlockchain()
