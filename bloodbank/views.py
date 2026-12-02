"""Example Django views wired to the ledger. Adapt app/template names to your project."""
import json

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.views import LoginView
from django.core.cache import cache
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET, require_POST

from .blockchain import LedgerError, blood_blockchain as ledger
from .forms import BloodRequestForm, DonationForm

is_admin = user_passes_test(lambda u: u.is_active and u.is_staff, login_url="login")


@login_required
def donate_blood(request):
    form = DonationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        cd = form.cleaned_data
        try:
            did = ledger.donation_requested(
                donor_id=request.user.username, blood_group=cd["bloodgroup"],
                volume_ml=cd["unit"], age=cd["age"], disease=cd["disease"], actor="donor")
            messages.success(request, f"Donation request recorded on the ledger (ref {did}).")
            return redirect("donate_blood")
        except LedgerError as exc:
            messages.error(request, str(exc))
    return render(request, "Donors_Portal.html", {"donation_form": form})


@login_required
def make_request(request):
    form = BloodRequestForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        cd = form.cleaned_data
        try:
            rid = ledger.request_created(
                patient_name=cd["patient_name"], hospital=cd["hospital"],
                blood_group=cd["bloodgroup"], volume_ml=cd["unit"],
                priority=cd["priority"], reason=cd["reason"], actor="patient",
                requester_id=request.user.username)
            messages.success(request, f"Blood request recorded (ref {rid}).")
            return redirect("make_request")
        except LedgerError as exc:
            messages.error(request, str(exc))
    return render(request, "Patients_Portal.html", {"request_form": form})


@is_admin
def admin_dashboard(request):
    inventory = ledger.inventory()
    ctx = {
        "inventory": inventory,
        "low_groups": [r["group"] for r in inventory if r["low"]],
        "expiring": ledger.expiring_soon(days=7),
        "pending_donations": ledger.pending_donations(),
        "pending_requests": ledger.pending_requests(),
        "stats": ledger.stats(),
        "chart_data": {"labels": [r["group"] for r in inventory],
                       "values": [r["volume_ml"] for r in inventory]},
    }
    return render(request, "admin_dashboard.html", ctx)


@is_admin
@require_POST
def admin_action(request):
    action, ref = request.POST.get("action", ""), request.POST.get("ref", "")
    actor = f"admin:{request.user.username}"
    try:
        if action == "approve_donation":
            unit = ledger.donation_approved(ref, actor=actor)
            messages.success(request, f"Donation approved - unit {unit} added to stock.")
        elif action == "reject_donation":
            ledger.donation_rejected(ref, reason=request.POST.get("reason", ""), actor=actor)
            messages.info(request, "Donation rejected.")
        elif action == "approve_request":
            units = ledger.request_approved(
                ref, allow_compatible=request.POST.get("allow_compatible") == "on", actor=actor)
            messages.success(request, f"Request approved - {len(units)} unit(s) issued.")
        elif action == "reject_request":
            ledger.request_rejected(ref, reason=request.POST.get("reason", ""), actor=actor)
            messages.info(request, "Request rejected.")
        else:
            messages.error(request, "Unknown action.")
    except LedgerError as exc:
        messages.error(request, str(exc))
    return redirect("admin_dashboard")


@is_admin
def ledger_explorer(request):
    ok, message = ledger.is_chain_valid()
    blocks = []
    for b in reversed(ledger.chain[-50:]):                       # newest 50 blocks
        blocks.append({**b, "pretty": json.dumps(b["transactions"], indent=2)})
    unit_id = request.GET.get("unit_id", "").strip()
    trail = ledger.trace_unit(unit_id) if unit_id else None
    return render(request, "ledger_explorer.html", {
        "valid": ok, "validation_message": message, "blocks": blocks,
        "stats": ledger.stats(), "unit_id": unit_id, "trail": trail,
        "trail_json": json.dumps(trail, indent=2) if trail else ""})


@require_GET
def verify_api(request):
    """Public integrity check: anyone can confirm the ledger has not been tampered with."""
    ok, message = ledger.is_chain_valid()
    return JsonResponse({"valid": ok, "message": message, "blocks": len(ledger.chain),
                         "latest_hash": ledger.chain[-1]["current_hash"]})


def home(request):
    return render(request, "home.html", {"inventory": ledger.inventory(), "stats": ledger.stats()})


def signup(request):
    form = UserCreationForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        login(request, user)
        messages.success(request, "Account created. Welcome!")
        return redirect("home")
    return render(request, "registration/signup.html", {"form": form})


@login_required
def my_records(request):
    """Each user sees only their own donations/requests, with the block each one was recorded in."""
    ok, message = ledger.is_chain_valid()
    return render(request, "my_records.html", {
        "records": ledger.records_for(request.user.username),
        "valid": ok, "validation_message": message})


class ThrottledLoginView(LoginView):
    """Login that locks an IP out for 5 minutes after 5 failed attempts."""
    template_name = "registration/login.html"
    max_attempts = 5
    window = 300

    def _key(self):
        return "login-fail:" + self.request.META.get("REMOTE_ADDR", "unknown")

    def post(self, request, *args, **kwargs):
        if cache.get(self._key(), 0) >= self.max_attempts:
            messages.error(request, "Too many failed attempts. Please try again in 5 minutes.")
            return self.get(request, *args, **kwargs)
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        key = self._key()
        cache.set(key, cache.get(key, 0) + 1, self.window)
        return super().form_invalid(form)

    def form_valid(self, form):
        cache.delete(self._key())
        return super().form_valid(form)
