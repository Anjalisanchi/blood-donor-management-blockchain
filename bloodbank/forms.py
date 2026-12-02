from django import forms

from .blockchain import (BLOOD_GROUPS, MAX_DONATION_ML, MIN_DONATION_ML, PRIORITY_ORDER,
                         REASON_CATEGORIES)


class DonationForm(forms.Form):
    unit = forms.IntegerField(min_value=MIN_DONATION_ML, max_value=MAX_DONATION_ML, label="Unit (in ml)")
    disease = forms.CharField(max_length=100, initial="None", label="Disease (if any)")
    age = forms.IntegerField(min_value=18, max_value=65)
    bloodgroup = forms.ChoiceField(choices=[(g, g) for g in BLOOD_GROUPS])


class BloodRequestForm(forms.Form):
    patient_name = forms.CharField(max_length=100)
    hospital = forms.CharField(max_length=120)
    reason = forms.ChoiceField(choices=[(r, r) for r in REASON_CATEGORIES])
    unit = forms.IntegerField(min_value=100, max_value=5000, label="Unit (in ml)")
    priority = forms.ChoiceField(choices=[(p, p) for p in PRIORITY_ORDER], initial="Normal")
    bloodgroup = forms.ChoiceField(choices=[(g, g) for g in BLOOD_GROUPS])
