from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("signup/", views.signup, name="signup"),
    path("my-records/", views.my_records, name="my_records"),
    path("donate/", views.donate_blood, name="donate_blood"),
    path("request/", views.make_request, name="make_request"),
    path("manage/", views.admin_dashboard, name="admin_dashboard"),
    path("manage/action/", views.admin_action, name="admin_action"),
    path("ledger/", views.ledger_explorer, name="ledger_explorer"),
    path("api/ledger/verify/", views.verify_api, name="ledger_verify"),
]
