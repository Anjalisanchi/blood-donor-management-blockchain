from django.core.management.base import BaseCommand

from bloodbank.blockchain import blood_blockchain as ledger


class Command(BaseCommand):
    help = "Fill the ledger with demo donations and requests so the dashboard has data."

    def handle(self, *args, **options):
        if len(ledger.chain) > 1:
            self.stdout.write("Ledger already has data - nothing seeded. Delete blockchain_data.json to reset.")
            return
        donors = [("O+", 3), ("O-", 2), ("A+", 3), ("A-", 1), ("B+", 3), ("B-", 1), ("AB+", 2), ("AB-", 1)]
        n = 0
        for group, count in donors:
            for _ in range(count):
                n += 1
                did = ledger.donation_requested(f"demo-donor-{n}", group, 450, 20 + n % 30)
                ledger.donation_approved(did)
        ledger.donation_requested("demo-donor-pending-1", "B+", 450, 28)
        ledger.donation_requested("demo-donor-pending-2", "O+", 350, 35)
        rid = ledger.request_created("Demo Patient A", "City Hospital", "A+", 450, "Normal", "Surgery")
        ledger.request_approved(rid)
        ledger.request_created("Demo Patient B", "Apollo Hospital", "O+", 900, "Emergency", "Accident / trauma")
        ledger.request_created("Demo Patient C", "Govt General Hospital", "AB-", 450, "Urgent", "Anaemia")
        ok, msg = ledger.is_chain_valid()
        self.stdout.write(self.style.SUCCESS(f"Seeded {len(ledger.chain)} blocks. Ledger check: {msg}"))
