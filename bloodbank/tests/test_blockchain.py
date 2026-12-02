import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from blockchain import BloodBlockchain, InsufficientStock, InvalidOperation  # noqa: E402


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "chain.json")
        self.bc = BloodBlockchain(self.path, difficulty=2, secret="test-secret")

    def stock(self, group="O+", ml=450, donor="d1"):
        did = self.bc.donation_requested(donor, group, ml, 30)
        return self.bc.donation_approved(did)

    def test_genesis_and_valid(self):
        self.assertEqual(len(self.bc.chain), 1)
        self.assertTrue(self.bc.is_chain_valid()[0])

    def test_no_pii_on_ledger(self):
        self.bc.donation_requested("Ravi Kumar", "A+", 450, 30)
        self.assertNotIn("ravi", json.dumps(self.bc.chain).lower())

    def test_inventory_derived_and_all_groups_present(self):
        self.stock("O+", 450)
        inv = {r["group"]: r for r in self.bc.inventory()}
        self.assertEqual(len(inv), 8)
        self.assertEqual(inv["O+"]["volume_ml"], 450)
        self.assertEqual(inv["AB-"]["volume_ml"], 0)

    def test_pow_difficulty(self):
        self.assertTrue(all(b["current_hash"].startswith("00") for b in self.bc.chain))

    def test_tamper_payload_detected(self):
        self.stock()
        self.bc.chain[1]["transactions"][0]["payload"]["volume_ml"] = 9999
        ok, msg = self.bc.is_chain_valid()
        self.assertFalse(ok)
        self.assertIn("Block 2", msg)

    def test_tamper_with_rehash_still_detected_by_next_link(self):
        self.stock(); self.stock(donor="d2")
        blk = self.bc.chain[1]
        blk["transactions"][0]["payload"]["volume_ml"] = 1
        blk["current_hash"] = self.bc.block_hash(blk)          # attacker recomputes own hash
        ok, msg = self.bc.is_chain_valid()
        self.assertFalse(ok)

    def test_forged_transaction_without_secret_detected(self):
        self.stock()
        tx = self.bc.chain[1]["transactions"][0]
        tx["actor"] = "hacker"                                 # signature no longer matches
        self.assertFalse(self.bc.is_chain_valid()[0])

    def test_persistence_roundtrip(self):
        self.stock()
        again = BloodBlockchain(self.path, difficulty=2, secret="test-secret")
        self.assertEqual(len(again.chain), len(self.bc.chain))
        self.assertTrue(again.is_chain_valid()[0])

    def test_corrupt_file_is_backed_up_not_lost(self):
        with open(self.path, "w") as f:
            f.write("{broken")
        BloodBlockchain(self.path, difficulty=2, secret="test-secret")
        self.assertTrue(any(".corrupt-" in f for f in os.listdir(self.dir)))

    def test_legacy_v1_file_is_archived(self):
        with open(self.path, "w") as f:
            json.dump([{"index": 1, "proof": 1, "previous_hash": "0", "data": "x", "current_hash": "abc"}], f)
        BloodBlockchain(self.path, difficulty=2, secret="test-secret")
        self.assertTrue(any(".legacy-" in f for f in os.listdir(self.dir)))

    def test_request_approval_allocates_and_issues(self):
        u = self.stock("O+", 450)
        rid = self.bc.request_created("Alice", "City Hospital", "O+", 400, "Emergency")
        self.assertEqual(self.bc.request_approved(rid), [u])
        self.assertEqual({r["group"]: r["volume_ml"] for r in self.bc.inventory()}["O+"], 0)

    def test_double_issue_prevented(self):
        self.stock("O+", 450)
        r1 = self.bc.request_created("A", "H", "O+", 400)
        r2 = self.bc.request_created("B", "H", "O+", 400)
        self.bc.request_approved(r1)
        with self.assertRaises(InsufficientStock):
            self.bc.request_approved(r2)

    def test_cannot_approve_twice(self):
        self.stock("O+", 450)
        r = self.bc.request_created("A", "H", "O+", 400)
        self.bc.request_approved(r)
        with self.assertRaises(InvalidOperation):
            self.bc.request_approved(r)

    def test_compatibility_fallback_only_when_allowed(self):
        self.stock("O-", 450)
        r = self.bc.request_created("A", "H", "A+", 400, "Emergency")
        with self.assertRaises(InsufficientStock):
            self.bc.request_approved(r)
        self.assertEqual(len(self.bc.request_approved(r, allow_compatible=True)), 1)

    def test_incompatible_group_never_used(self):
        self.stock("A+", 450)
        r = self.bc.request_created("A", "H", "O+", 400)
        with self.assertRaises(InsufficientStock):
            self.bc.request_approved(r, allow_compatible=True)    # A+ cannot give to O+

    def test_expired_units_not_counted(self):
        self.stock("B+", 450)
        for t in self.bc.chain[-1]["transactions"]:
            t["payload"]["expires_at"] = "2000-01-01T00:00:00+00:00"
        self.assertEqual({r["group"]: r["volume_ml"] for r in self.bc.inventory()}["B+"], 0)

    def test_priority_ordering(self):
        self.bc.request_created("n", "H", "O+", 100, "Normal")
        self.bc.request_created("e", "H", "O+", 100, "Emergency")
        self.assertEqual([r["priority"] for r in self.bc.pending_requests()], ["Emergency", "Normal"])

    def test_validation_rules(self):
        with self.assertRaises(InvalidOperation):
            self.bc.donation_requested("x", "O+", 450, 17)
        with self.assertRaises(InvalidOperation):
            self.bc.donation_requested("x", "O+", 450, 30, disease="Hepatitis B")
        with self.assertRaises(InvalidOperation):
            self.bc.donation_requested("x", "Z+", 450, 30)
        with self.assertRaises(InvalidOperation):
            self.bc.donation_requested("x", "O+", -5, 30)

    def test_trace_unit_full_provenance(self):
        u = self.stock("O+", 450)
        r = self.bc.request_created("A", "H", "O+", 400)
        self.bc.request_approved(r)
        events = [e["event"] for e in self.bc.trace_unit(u)]
        self.assertEqual(events, ["DONATION_APPROVED", "REQUEST_APPROVED"])

    def test_concurrent_writes_keep_chain_valid(self):
        def work(i):
            self.bc.donation_requested(f"donor{i}", "O+", 450, 30)
        ts = [threading.Thread(target=work, args=(i,)) for i in range(15)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(self.bc.chain), 16)
        self.assertTrue(self.bc.is_chain_valid()[0])
        self.assertEqual([b["index"] for b in self.bc.chain], list(range(1, 17)))

    def test_batch_block_shares_merkle_root(self):
        self.bc.add_events([("A", {"x": 1}), ("B", {"x": 2}), ("C", {"x": 3})])
        self.assertEqual(len(self.bc.chain[-1]["transactions"]), 3)
        self.assertTrue(self.bc.is_chain_valid()[0])

    # ---------- privacy / security additions ----------
    def test_free_text_reason_rejected(self):
        with self.assertRaises(InvalidOperation):
            self.bc.request_created("A", "H", "O+", 400, "Normal", reason="HIV positive, weak")

    def test_reason_category_is_stored_and_nothing_else(self):
        self.bc.request_created("Secret Name", "H", "O+", 400, "Normal", reason="Surgery")
        dump = json.dumps(self.bc.chain)
        self.assertIn("Surgery", dump)
        self.assertNotIn("secret name", dump.lower())

    def test_donation_volume_limits(self):
        for bad in (100, 199, 601, 5000):
            with self.assertRaises(InvalidOperation):
                self.bc.donation_requested("x", "O+", bad, 30)
        self.assertTrue(self.bc.donation_requested("x", "O+", 450, 30))

    def test_age_and_disease_never_stored(self):
        self.bc.donation_requested("x", "O+", 450, 37, disease="None")
        for tx in self.bc.chain[-1]["transactions"]:
            self.assertNotIn("age", tx["payload"])
            self.assertNotIn("disease", tx["payload"])

    def test_secret_key_file_created_and_reused(self):
        import unittest.mock as mock
        path = os.path.join(self.dir, "other.json")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LEDGER_SECRET", None)
            a = BloodBlockchain(path, difficulty=2)
            self.assertTrue(os.path.exists(path + ".key"))
            a.donation_requested("x", "O+", 450, 30)
            b = BloodBlockchain(path, difficulty=2)           # reopen: same key -> still valid
            self.assertTrue(b.is_chain_valid()[0])
        with open(path + ".key") as f:
            self.assertNotIn("demo-secret", f.read())

    def test_records_for_returns_only_own_records(self):
        did = self.bc.donation_requested("alice", "O+", 450, 30)
        self.bc.donation_approved(did)
        self.bc.donation_requested("bob", "A+", 450, 30)
        self.bc.request_created("Pat", "H", "O+", 400, "Normal", "Surgery", requester_id="alice")
        self.bc.request_created("Pat2", "H", "A+", 400, "Normal", "Surgery", requester_id="bob")
        mine = self.bc.records_for("alice")
        self.assertEqual(len(mine["donations"]), 1)
        self.assertEqual(len(mine["requests"]), 1)
        self.assertEqual(mine["donations"][0]["status"], "APPROVED")
        self.assertTrue(mine["donations"][0]["unit_id"].startswith("UNIT-"))
        self.assertIsInstance(mine["donations"][0]["block"], int)
        self.assertEqual(self.bc.records_for("nobody"), {"donations": [], "requests": []})

    def test_request_status_visible_in_records_after_approval(self):
        self.stock("O+", 450, donor="d9")
        rid = self.bc.request_created("P", "H", "O+", 400, "Normal", "Surgery", requester_id="carol")
        self.bc.request_approved(rid)
        rec = self.bc.records_for("carol")["requests"][0]
        self.assertEqual(rec["status"], "APPROVED")
        self.assertEqual(len(rec["units"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
