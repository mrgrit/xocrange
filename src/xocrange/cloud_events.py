"""C1 v0.5 `xoc-cloud`: audit records of the practice cloud (M20, ADR 0015 §4).

The practice cloud keeps an audit history in CloudTrail's record format. The school's Range Control hands this
Core the records of its own learner's accounts (`/v1/range/cloud/events`, pulled with the range certificate);
each item is `{"account_id": ..., "record": {...}}`. The record is untrusted input: required fields are checked
one by one, optional fields that do not fit are left out, request and response bodies are not copied into the
event (the stored evidence keeps the whole record). tenant_id/range_id come from the collector's server-side
identity, never from the record. Core only stores these events: the cloud itself stays in the module.
"""
import ipaddress
import re

from .documents import json_document
from .errors import XocError
from .events import make_event

VERSION = "xoc.event/0.5.0"
ACCOUNT = re.compile(r"[0-9]{12}")
SERVICE = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
ACTION = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
WORD = re.compile(r"[A-Za-z]{1,40}")
REGION = re.compile(r"[a-z0-9-]{1,32}")
KEY = re.compile(r"[A-Z0-9]{16,32}")
CODE = re.compile(r"[A-Za-z0-9_.]{1,96}")
IDENT = re.compile(r"[A-Za-z0-9-]{1,64}")
UNSAFE = re.compile(r"[\x00-\x1f]")

# Calls that change who may do what, or what is recorded or exposed: shown with a higher severity so that a
# learner's SIEM points at them. This is a display weight, not a verdict; grading is not done here.
SENSITIVE = {
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs", "DeleteLogGroup",
    "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateUser", "AttachUserPolicy", "AttachRolePolicy",
    "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "UpdateAssumeRolePolicy", "AddUserToGroup",
    "DeactivateMFADevice", "DeleteAccountPasswordPolicy", "UpdateAccountPasswordPolicy",
    "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "CreateNetworkAclEntry", "ReplaceNetworkAclEntry",
    "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutPublicAccessBlock", "DeletePublicAccessBlock",
    "DisableKey", "ScheduleKeyDeletion", "PutKeyPolicy", "ModifyDBInstance", "ModifySnapshotAttribute", "ModifyImageAttribute",
    "DeleteWebACL", "DisassociateWebACL",
}
DENIED = ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation", "AccessDeniedException", "AuthFailure")


def _bad():
    raise XocError("invalid_event", "Cloud audit record fields are missing or invalid.")


def _need(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        _bad()
    return value


def _fits(value, pattern):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _text(value, limit):
    return value[:limit] if isinstance(value, str) and value and not UNSAFE.search(value[:limit]) else None


def _resources(record):
    """Up to 8 names of what the call touched: CloudTrail's `resources`, else identifiers among the request parameters."""
    found = []
    for item in record.get("resources") or []:
        if isinstance(item, dict):
            found.append(item.get("ARN") or item.get("resourceName"))
    parameters = record.get("requestParameters")
    if not found and isinstance(parameters, dict):
        for key, value in parameters.items():
            if isinstance(value, str) and re.search(r"(Id|Name|Arn|Bucket|Key)$", key, re.I):
                found.append(value)
    out = []
    for value in found:
        value = _text(value, 256)
        if value and value not in out:
            out.append(value)
    return out[:8]


def xoc_cloud(raw, ctx):
    item = json_document(raw)
    record = item.get("record") if isinstance(item, dict) else None
    if not isinstance(record, dict):
        raise XocError("unsupported_event", "Cloud audit items must be {account_id, record}.")
    identity = record.get("userIdentity") if isinstance(record.get("userIdentity"), dict) else {}
    source = _need(record.get("eventSource"), SERVICE)
    action = _need(record.get("eventName"), ACTION)
    cloud = {"service": source.removesuffix(".amazonaws.com"), "action": action,
             "event_type": _need(record.get("eventType"), WORD), "account_id": _need(item.get("account_id"), ACCOUNT),
             "event_id": _need(record.get("eventID"), IDENT)}
    for key, value, pattern in (("region", record.get("awsRegion"), REGION), ("principal_type", identity.get("type"), WORD),
                                ("access_key_id", identity.get("accessKeyId"), KEY), ("error_code", record.get("errorCode"), CODE),
                                ("request_id", record.get("requestID"), IDENT)):
        value = _fits(value, pattern)
        if value:
            cloud[key] = value
    principal = _text(identity.get("arn") or identity.get("userName") or identity.get("principalId"), 256)
    for key, value in (("principal", principal), ("source", _text(record.get("sourceIPAddress"), 128)),
                       ("user_agent", _text(record.get("userAgent"), 256))):
        if value:
            cloud[key] = value
    if isinstance(record.get("readOnly"), bool):
        cloud["read_only"] = record["readOnly"]
    resources = _resources(record)
    if resources:
        cloud["resources"] = resources
    login_failed = action == "ConsoleLogin" and (record.get("responseElements") or {}).get("ConsoleLogin") == "Failure"
    failed = bool(record.get("errorCode")) or login_failed
    if login_failed or cloud.get("error_code") in DENIED:
        severity = 50
    elif action in SENSITIVE and not failed:
        severity = 60
    elif failed:
        severity = 40
    else:
        severity = 10 if cloud.get("read_only") else 30
    event = make_event(raw, ctx, "xoc-cloud", discriminator=cloud["event_id"], timestamp=record.get("eventTime"), category="cloud",
                       kind="access" if cloud.get("read_only") else "audit", action=action[:64],
                       outcome="failure" if failed else "success", severity=severity, version=VERSION)
    event["cloud"] = cloud
    if principal:
        event["user"] = {"id": principal}
    try:
        event["network"] = {"source": {"ip": str(ipaddress.ip_address(cloud.get("source", "")))}}
    except ValueError:
        pass                                    # a service name (for example cloudtrail.amazonaws.com), not an address
    return [event]
