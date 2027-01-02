# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The mail service of the Control Plane: Resend or Amazon SES, one at a time
(`app/services/email/`), and the AWS role SES is used with
(`app/services/aws_role.py`).
"""

from __future__ import annotations

import ast
import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app import env_registry
from app.services import aws_role
from app.services.email import EmailService, MailNotSent, MailOutcomeUnknown, choice, port, ses
from tests import mail_stand_in as stand_in

ADDRESS, SECRET = "olive@customer.example", "s3cret-code-9"
HTML = (f'<html><head><title>t</title><style>x{{}}</style></head><body><p>Hi Olive &amp; co,</p>'
        f'<p>Open <a href="https://acme.example/invitation#{SECRET}">your link</a> now.</p></body></html>')


@pytest.fixture
def aws(monkeypatch, tmp_path):
    with stand_in.aws(monkeypatch, tmp_path) as made:
        yield made


def deliver(html: str = HTML):
    return asyncio.run(EmailService().deliver(ADDRESS, "Your invitation", html))


# --- Resend, as before ------------------------------------------------------------------------


@pytest.mark.parametrize("chosen", [None, "resend"])
def test_resend_gets_what_it_always_got(monkeypatch, chosen):
    with stand_in.resend_service(monkeypatch) as got:
        monkeypatch.setenv("BRUTOR_RESEND_FROM_EMAIL", "us@example.com")
        if chosen:
            monkeypatch.setenv("BRUTOR_MAIL_SENDER", chosen)
        assert choice.start_problems() == []
        assert deliver() == "re-1"
        assert choice.health() == "ok"
    assert got == [{"url": "https://api.resend.com/emails", "authorization": "Bearer re_a-key", "type": "application/json", "body": {
        "from": "Brutor AI <us@example.com>", "to": [ADDRESS], "subject": "Your invitation", "html": HTML}}]


def test_resend_keeps_its_default_sender_address_and_raises_what_it_raised(monkeypatch):
    with stand_in.resend_service(monkeypatch, status=422) as got:
        with pytest.raises(httpx.HTTPStatusError):
            deliver()
        assert asyncio.run(EmailService().send_message(ADDRESS, "s", HTML)) is None
    assert got[0]["body"]["from"] == "Brutor AI <noreply@brutor.ai>" and len(got) == 2


def test_with_no_setting_no_mail_is_sent_and_nothing_fails(monkeypatch):
    with stand_in.resend_service(monkeypatch, key=None) as got:
        assert choice.start_problems() == [] and choice.sender() is None
        assert deliver() is None
        assert choice.health() == "down"
    assert got == []


# --- the choice ---------------------------------------------------------------------------------


def _start(monkeypatch, aws, role="pod", **settings):
    for name in stand_in.MAIL_NAMES:
        monkeypatch.delenv(name, raising=False)
    stand_in.give_role(monkeypatch, role, aws)
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    return "\n".join(str(problem) for problem in choice.start_problems())


SES = stand_in.SETTINGS


def test_ses_whole_is_accepted(monkeypatch, aws):
    for role in ("pod", "ecs", "web-identity"):
        assert _start(monkeypatch, aws, role, **SES) == ""
    assert _start(monkeypatch, aws, **SES, BRUTOR_SES_CONFIGURATION_SET="agent-control") == ""


@pytest.mark.parametrize("settings, says", [
    ({"BRUTOR_MAIL_SENDER": "resend"}, r"BRUTOR_RESEND_API_KEY is required.*set the API key of your Resend account"),
    ({k: v for k, v in SES.items() if k != "BRUTOR_SES_REGION"}, r"BRUTOR_SES_REGION is required.*set the AWS region"),
    ({k: v for k, v in SES.items() if k != "BRUTOR_SES_FROM_EMAIL"}, r"BRUTOR_SES_FROM_EMAIL is required.*set an address"),
    ({k: v for k, v in SES.items() if k != "BRUTOR_MAIL_SENDER"}, r"BRUTOR_MAIL_SENDER is required.*say ses .*or remove it"),
    ({"BRUTOR_RESEND_API_KEY": "k", "BRUTOR_SES_REGION": "eu-west-1"}, r"BRUTOR_MAIL_SENDER is required"),
    ({**SES, "BRUTOR_RESEND_API_KEY": "k"}, r"BRUTOR_RESEND_API_KEY is not valid.*one service sends at a time: remove it"),
    ({**SES, "BRUTOR_RESEND_FROM_EMAIL": "a@b.example"}, r"BRUTOR_RESEND_FROM_EMAIL is not valid.*remove it"),
    ({"BRUTOR_MAIL_SENDER": "resend", "BRUTOR_RESEND_API_KEY": "k", "BRUTOR_SES_CONFIGURATION_SET": "x"},
     r"BRUTOR_SES_CONFIGURATION_SET is not valid.*remove it"),
])
def test_a_half_or_doubled_setting_is_refused_with_what_to_do(monkeypatch, aws, settings, says):
    said = _start(monkeypatch, aws, **settings)
    assert re.search(says, said), said
    assert "\n" not in said, "one mistake, one sentence"


@pytest.mark.parametrize("name, value", [
    ("BRUTOR_MAIL_SENDER", "smtp"), ("BRUTOR_SES_REGION", "Ireland"), ("BRUTOR_SES_REGION", "eu-west-1.evil.example/"),
    ("BRUTOR_SES_FROM_EMAIL", "Us <us@example.com>"), ("BRUTOR_SES_FROM_EMAIL", "nobody.at.home"),
    ("BRUTOR_SES_CONFIGURATION_SET", "a b"),
])
def test_a_wrong_value_is_refused_by_the_registry_and_not_repeated(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(env_registry.EnvError) as refused:
        env_registry.check(enterprise=False, missing=False)
    assert name in str(refused.value) and value not in str(refused.value)


def test_the_application_does_not_start_with_half_a_setting(monkeypatch, aws):
    from tests.app_factory import create_app

    _start(monkeypatch, aws, **{**SES, "BRUTOR_RESEND_API_KEY": "k"})
    with pytest.raises(env_registry.EnvError, match="one service sends at a time"):
        create_app()


def test_a_changed_setting_is_another_sender(monkeypatch, aws):
    first = choice.sender()
    assert choice.sender() is first, "the keys of the role are kept"
    monkeypatch.setenv("BRUTOR_SES_FROM_EMAIL", "other@mail.example")
    assert choice.sender() is not first


# --- the role --------------------------------------------------------------------------------------


@pytest.mark.parametrize("variables, says", [
    ({}, r"no AWS role: give its service account one .*A long-lived access key is not used"),
    ({"AWS_ACCESS_KEY_ID": "AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "x"}, r"A long-lived access key is not used"),
    ({"AWS_ROLE_ARN": "arn"}, r"AWS_WEB_IDENTITY_TOKEN_FILE is required"),
    ({"AWS_WEB_IDENTITY_TOKEN_FILE": "/t"}, r"AWS_ROLE_ARN is required"),
    ({"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://evil.example/v1/credentials", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/t"},
     r"AWS_CONTAINER_CREDENTIALS_FULL_URI is not valid"),
    ({"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "@evil.example/"}, r"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not valid"),
])
def test_ses_without_a_role_is_refused(monkeypatch, aws, variables, says):
    said = _start(monkeypatch, aws, "none", **SES, **variables)
    assert re.search(says, said), said


def test_pod_identity_without_its_token_is_refused(monkeypatch, aws):
    monkeypatch.delenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
    assert "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE is required" in str(choice.start_problems()[0])


@pytest.mark.parametrize("how", ["pod", "ecs", "web-identity"])
def test_a_mail_is_signed_with_the_role_whatever_else_lies_about(monkeypatch, aws, how):
    stand_in.give_role(monkeypatch, how, aws)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAOFAPERSON")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "of-a-person")
    assert deliver() == "0102-1"
    assert (aws.asked, aws.badly_signed) == ([how], 0)


def test_a_token_goes_to_the_known_agent_only(monkeypatch, aws):
    monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", f"{aws.address}/v1/credentials?elsewhere")
    with pytest.raises(MailNotSent, match="no_aws_role"):
        deliver()
    assert aws.asked == [] and aws.calls == 0


def test_the_agents_addresses_are_those_aws_documents():
    assert aws_role.POD_IDENTITY == ("http://169.254.170.23/v1/credentials", "http://[fd00:ec2::23]/v1/credentials")
    assert aws_role.ECS == "http://169.254.170.2"
    assert ses.ses_address("eu-west-1") == "https://email.eu-west-1.amazonaws.com"
    assert aws_role.sts_address("eu-west-1") == "https://sts.eu-west-1.amazonaws.com"


def test_keys_are_kept_renewed_before_their_end_and_used_until_it(aws):
    deliver(), deliver()
    assert aws.asked == ["pod"]
    role = choice.sender()._role
    aws.new_keys()
    role._keys = aws_role.Keys("old", "old", "old", datetime.now(timezone.utc) + timedelta(minutes=4))
    deliver()
    assert aws.asked == ["pod", "pod"] and aws.badly_signed == 0
    # Nobody gives new ones: the old ones are good until their end, and no longer.
    aws.good_tokens = set()
    role._keys = aws_role.Keys(aws.keys["id"], aws.keys["secret"], aws.keys["token"],
                               datetime.now(timezone.utc) + timedelta(minutes=1))
    deliver()
    assert len(aws.taken) == 4
    role._keys = aws_role.Keys(aws.keys["id"], aws.keys["secret"], aws.keys["token"], datetime.now(timezone.utc))
    with pytest.raises(MailNotSent, match="no_aws_role"):
        deliver()


def test_the_signature_is_the_aws_sdks():
    """Against botocore's, which the package ships for other features."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    at = datetime.now(timezone.utc)
    body = b'{"a": "\xc3\xa9"}'
    url = "https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails"
    request = AWSRequest("POST", url, headers={"content-type": "application/json"}, data=body)
    SigV4Auth(Credentials("AKID", "sec/ret+", "tok=="), "ses", "eu-west-1").add_auth(request)
    stamp = request.headers["X-Amz-Date"]
    at = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    ours = aws_role.signature(
        aws_role.Keys("AKID", "sec/ret+", "tok==", at), "ses", "eu-west-1", at, "POST", "/v2/email/outbound-emails",
        {"host": "email.eu-west-1.amazonaws.com", "content-type": "application/json", "x-amz-date": stamp,
         "x-amz-security-token": "tok=="}, body)
    assert ours == request.headers["Authorization"]


# --- what SES is sent -------------------------------------------------------------------------------


def test_what_ses_gets(monkeypatch, aws):
    monkeypatch.setenv("BRUTOR_SES_CONFIGURATION_SET", "agent-control")
    deliver()
    (mail,) = aws.taken
    assert mail["FromEmailAddress"] == f"Brutor AI <{stand_in.FROM}>"
    assert mail["Destination"] == {"ToAddresses": [ADDRESS]}
    assert mail["ConfigurationSetName"] == "agent-control"
    simple = mail["Content"]["Simple"]
    assert simple["Subject"]["Data"] == "Your invitation" and simple["Body"]["Html"]["Data"] == HTML
    assert simple["Body"]["Text"]["Data"] == (
        f"Hi Olive & co,\n\nOpen your link\n\nhttps://acme.example/invitation#{SECRET}\n\nnow.\n")
    # A link that SES leads through itself would show it the code.
    assert mail["ConfigurationOverrides"]["Tracking"] == {
        "OpenTrackingEnabled": "DISABLED", "ClickTrackingEnabled": "DISABLED"}

    # And the shape is SES's own, by the SDK's description of it.
    import botocore.session
    from botocore.validate import validate_parameters

    operation = botocore.session.Session().get_service_model("sesv2").operation_model("SendEmail")
    validate_parameters(mail, operation.input_shape)
    assert operation.http == {"method": "POST", "requestUri": "/v2/email/outbound-emails"}


def test_without_a_configuration_set_none_is_named(aws):
    deliver()
    assert "ConfigurationSetName" not in aws.taken[0]


# --- again, or not --------------------------------------------------------------------------------------


@pytest.mark.parametrize("refusal", [
    (429, "TooManyRequestsException", "Maximum sending rate exceeded."),
    (400, "ThrottlingException", "Rate exceeded"),
    (403, "ExpiredTokenException", "The security token included in the request is expired"),
])
def test_what_ses_certainly_did_not_take_is_tried_again(aws, refusal):
    aws.refusals = [refusal]
    assert deliver() == "0102-1"
    assert aws.calls == 2


def test_refused_keys_are_asked_for_anew(aws):
    deliver()
    aws.refusals = [(403, "ExpiredTokenException", "")]
    deliver()
    assert aws.asked == ["pod", "pod"]


def test_it_gives_up_after_three_calls(aws):
    aws.refusals = [(429, "TooManyRequestsException", "")] * 9
    with pytest.raises(MailNotSent, match="too_fast"):
        deliver()
    assert aws.calls == 3


def test_a_connection_that_was_not_made_is_tried_again(monkeypatch, aws):
    real, tries = aws_role.call, []

    def call(*args, **kwargs):
        tries.append(1)
        if len(tries) < 3:
            raise aws_role.NotReached("ConnectError")
        return real(*args, **kwargs)

    monkeypatch.setattr(aws_role, "call", call)
    assert deliver() == "0102-1" and len(aws.taken) == 1


@pytest.mark.parametrize("error, kind", [
    (httpx.ConnectError, aws_role.NotReached), (httpx.ConnectTimeout, aws_role.NotReached),
    (httpx.PoolTimeout, aws_role.NotReached), (httpx.ProxyError, aws_role.NotReached),
    (httpx.ReadTimeout, aws_role.NoAnswer), (httpx.WriteTimeout, aws_role.NoAnswer), (httpx.WriteError, aws_role.NoAnswer),
    (httpx.ReadError, aws_role.NoAnswer), (httpx.RemoteProtocolError, aws_role.NoAnswer),
])
def test_only_a_missing_connection_is_known_not_to_have_arrived(monkeypatch, aws, error, kind):
    choice.sender()._role.keys()

    class Broken(httpx.Client):
        def stream(self, *_, **__):
            raise error("x")

    monkeypatch.setattr(aws_role, "outbound_client", lambda **_: Broken())
    with pytest.raises(kind):
        choice.sender()._call("GET", "/v2/email/account")


def test_a_mail_whose_answer_was_lost_is_not_sent_a_second_time(aws):
    aws.silent = True
    with pytest.raises(MailOutcomeUnknown, match="outcome_unknown"):
        deliver()
    assert len(aws.taken) == 1


@pytest.mark.parametrize("refusal", [(500, "InternalServiceErrorException", ""), (503, "ServiceUnavailable", "")])
def test_an_error_of_sess_own_is_not_repeated(aws, refusal):
    aws.refusals = [refusal]
    with pytest.raises(MailOutcomeUnknown):
        deliver()
    assert aws.calls == 1


@pytest.mark.parametrize("refusal, code", [
    ((400, "MessageRejected", f"Email address is not verified: {ADDRESS}"), "MessageRejected"),
    ((400, "AccountSuspendedException", ""), "AccountSuspendedException"),
    ((403, "AccessDeniedException", ""), "AccessDeniedException"),
    ((429, "TooManyRequestsException", "Daily message quota exceeded."), "daily_limit_reached"),
    ((400, f"to {ADDRESS}", ""), "http_400"),
])
def test_a_refusal_is_final_and_named_without_the_address(aws, refusal, code):
    aws.refusals = [refusal]
    with pytest.raises(MailNotSent) as refused:
        deliver()
    assert (refused.value.code, str(refused.value), aws.calls) == (code, code, 1)


def test_every_call_has_a_time_limit():
    for times in (aws_role._KEY_TIMES, aws_role._CALL_TIMES, ses._HEALTH_TIMES):
        assert all(limit and limit <= 15 for limit in (times.connect, times.read, times.write, times.pool))


# --- nothing of a mail in a log -----------------------------------------------------------------------------


def _outcomes(aws):
    service = EmailService()
    deliver()
    asyncio.run(service.send_message(ADDRESS, f"to {ADDRESS}", HTML))
    for refusal in ((400, "MessageRejected", f"not verified: {ADDRESS} {SECRET}"), (500, "X", ADDRESS)):
        aws.refusals = [refusal]
        assert asyncio.run(service.send_message(ADDRESS, f"to {ADDRESS}", HTML)) is None
    aws.silent = True
    assert asyncio.run(service.send_message(ADDRESS, "s", HTML)) is None


def test_no_address_link_or_code_is_logged_with_ses(aws, caplog):
    caplog.set_level(logging.DEBUG)
    _outcomes(aws)
    for hidden in (ADDRESS, SECRET, "acme.example", aws.keys["secret"], aws.keys["token"], "a-token-of-kubernetes"):
        assert hidden not in caplog.text
    assert "MessageRejected" in caplog.text and "outcome_unknown" in caplog.text


@pytest.mark.parametrize("key, status", [("re_a-key", 200), ("re_a-key", 422), (None, 200)])
def test_no_address_link_or_code_is_logged_with_resend_or_without_mail(monkeypatch, caplog, key, status):
    caplog.set_level(logging.DEBUG)
    with stand_in.resend_service(monkeypatch, key=key, status=status):
        asyncio.run(EmailService().send_message(ADDRESS, f"to {ADDRESS}", HTML))
    for hidden in (ADDRESS, SECRET, "acme.example", "re_a-key"):
        assert hidden not in caplog.text


# --- health ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("account, state", [
    ({}, "ok"), ({"SendingEnabled": False}, "down"), ({"EnforcementStatus": "SHUTDOWN"}, "down"),
    ({"EnforcementStatus": "PROBATION"}, "degraded"), ({"ProductionAccessEnabled": False}, "degraded"),
])
def test_the_health_is_what_ses_says_of_the_account(aws, account, state):
    aws.account.update(account)
    assert choice.health() == state


def test_the_health_without_keys_without_an_answer_and_without_permission(monkeypatch, aws):
    aws.good_tokens = set()
    assert choice.health() == "down"
    monkeypatch.setattr(choice, "_ses", None)
    aws.good_tokens = {"a-token-of-kubernetes"}
    aws.account_status = 403
    assert choice.health() == "degraded"
    monkeypatch.setattr(choice, "_ses", None)

    def nobody(*_, **__):
        raise aws_role.NotReached("ConnectError")

    monkeypatch.setattr(aws_role, "call", nobody)
    assert choice.health() == "down"


def test_the_health_is_asked_again_and_trouble_sooner(monkeypatch, aws):
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(ses.time, "monotonic", lambda: clock.now)
    assert choice.health() == "ok" and choice.health() == "ok" and aws.asked_for_account == 1
    aws.account["SendingEnabled"] = False
    clock.now += ses._KEPT
    assert choice.health() == "down" and aws.asked_for_account == 2
    aws.account["SendingEnabled"] = True
    clock.now += ses._TROUBLE_KEPT
    assert choice.health() == "ok"


# --- every mail goes through the chosen sender --------------------------------------------------------------------


def test_the_welcome_message_and_a_security_notice_go_through_ses(aws, monkeypatch):
    from app.services.mfa import notify

    assert asyncio.run(EmailService().send_welcome_email(ADDRESS, "olive", "Olive", "Acme", "default")) == "0102-1"
    row = SimpleNamespace(id=1, tenant_id="default", email=ADDRESS, full_name="Olive", username="olive")
    assert notify.send(row, "2fa_enabled") is True
    assert [m["Content"]["Simple"]["Subject"]["Data"] for m in aws.taken] == [
        "Welcome to Acme — Brutor AI Platform", "Two-Factor Authentication Enabled — Brutor AI"]


def test_the_alert_of_a_lost_notice_names_the_settings_of_the_sender_in_use(aws, monkeypatch):
    from app.services.mfa import notify

    added = []
    db = SimpleNamespace(query=lambda _: SimpleNamespace(filter=lambda *_: SimpleNamespace(first=lambda: None)),
                         add=added.append, commit=lambda: None)
    aws.refusals = [(400, "MessageRejected", ADDRESS)]
    row = SimpleNamespace(id=1, tenant_id="default", email=ADDRESS, full_name="Olive", username="olive")
    assert notify.send(row, "2fa_enabled", db=db) is False
    assert "BRUTOR_SES_FROM_EMAIL" in added[0].message and "RESEND" not in added[0].message
    assert "MessageRejected" in added[0].message and ADDRESS not in added[0].message


REPO = Path(__file__).resolve().parents[1]
PLATFORM = REPO.parent
MAIL = "app/services/email/"
#: What only the package of the mail services may hold.
_SERVICE = re.compile(r"api\.resend\.com|https?://email\.|email-smtp|/v2/email/|sendgrid|mailgun|postmarkapp", re.I)
_MODULES = {"smtplib", "aiosmtplib", "resend", "sendgrid"}
_INNER = {f"app.services.email.{name}" for name in ("resend", "ses", "port", "email_service")}
_SETTINGS = {"BRUTOR_RESEND_API_KEY", "BRUTOR_RESEND_FROM_EMAIL", "BRUTOR_SES_REGION", "BRUTOR_SES_FROM_EMAIL",
             "BRUTOR_SES_CONFIGURATION_SET"}


def ways_around(source: str) -> list:
    """What in `source` sends a mail by itself, or reads the settings of a
    mail service, instead of asking `EmailService` and `choice`."""
    tree, found = ast.parse(source), []
    documented = {id(node.body[0].value) for node in ast.walk(tree)
                  if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                  and node.body and isinstance(node.body[0], ast.Expr)}
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module, *(f"{node.module}.{alias.name}" for alias in node.names)]
        for name in names:
            if name.split(".")[0] in _MODULES or name in _INNER:
                found.append(f"{node.lineno}: imports {name}")
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in documented \
                and _SERVICE.search(node.value):
            found.append(f"{node.lineno}: names a mail service's address")
        if isinstance(node, (ast.Name, ast.Attribute)) and (getattr(node, "id", None) or getattr(node, "attr", None)) in _SETTINGS:
            found.append(f"{node.lineno}: reads the setting of a mail service")
        if isinstance(node, ast.Call) and any(isinstance(a, ast.Constant) and a.value in ("ses", "sesv2") for a in node.args) \
                and (getattr(node.func, "attr", None) or getattr(node.func, "id", None)) in ("client", "resource", "aws_client", "call"):
            found.append(f"{node.lineno}: calls Amazon SES")
    return found


def test_nobody_but_the_mail_package_talks_to_a_mail_service():
    seen, offences = 0, []
    for root in ("app", "enterprise/brutor_enterprise"):
        for path in sorted((REPO / root).rglob("*.py")):
            relative = path.relative_to(REPO).as_posix()
            if relative.startswith(MAIL) or relative == "app/env_vars.py":
                continue
            seen += 1
            offences += [f"{relative}:{what}" for what in ways_around(path.read_text(encoding="utf-8"))]
    assert seen > 300 and offences == []


@pytest.mark.parametrize("source", [
    'URL = "https://api.resend.com/emails"\n',
    "import resend\n",
    "import smtplib\n",
    "from app.services.email.resend import ResendSender\n",
    "from app.services.email import ses\n",
    "from app.env_vars import BRUTOR_RESEND_API_KEY\nkey = BRUTOR_RESEND_API_KEY.exact()\n",
    'aws_client("sesv2")\n',
    'aws_role.call(role, "ses", "eu-west-1")\n',
])
def test_the_guard_finds_a_way_around(source):
    assert ways_around(source)


def test_the_guard_lets_the_common_way_through():
    assert ways_around('"""Once by https://api.resend.com/emails."""\nfrom app.services.email import EmailService, choice\n') == []


def test_no_other_component_sends_mail():
    """The gateway and the workers queue what they want sent; the Control
    Plane sends it."""
    for component in ("core-gateway/src", "core-gateway/enterprise/src", "kb-connectors/src", "kb-uploader/src", "witness/src"):
        for path in (PLATFORM / component).rglob("*.rs") if (PLATFORM / component).is_dir() else ():
            assert not re.search(r"api\.resend\.com|\blettre::|/v2/email/outbound|email-smtp", path.read_text(encoding="utf-8")), path
