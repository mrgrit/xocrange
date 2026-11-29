"""C1 v0.5 `xoc-cloud`: records of the practice cloud (M20, ADR 0015 §4) — audit records, VPC flow log records
and Network Firewall alerts.

The practice cloud keeps an audit history in CloudTrail's record format. The school's Range Control hands this
Core the records of its own learner's accounts (`/v1/range/cloud/events`, pulled with the range certificate);
each item is `{"account_id": ..., "record": {...}}`. The record is untrusted input: required fields are checked
one by one, optional fields that do not fit are left out, request and response bodies are not copied into the
event (the stored evidence keeps the whole record). tenant_id/range_id come from the collector's server-side
identity, never from the record. Core only stores these events: the cloud itself stays in the module.

An item with a `kind` is a security log record instead: `vpc-flow` (the fields of a flow log record) or
`network-firewall-alert` (the firewall's alert log record, whose `event` is a Suricata EVE alert). The learner
gets them only for what they turned on in the cloud: a flow log, a firewall's alert logging.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timezone

from .documents import json_document
from .errors import XocError
from .events import endpoint, make_event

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
RESOURCE = re.compile(r"[a-z]{1,12}-[0-9a-f]{8,32}")
FIREWALL = re.compile(r"[A-Za-z0-9-]{1,128}")
PROTOCOL = re.compile(r"[a-z0-9-]{1,20}")
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
LARGEST = 2 ** 63 - 1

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


def _whole(value, low=0, high=LARGEST):
    """A whole number given as a number or as digits (flow log fields are written either way)."""
    if isinstance(value, bool) or not isinstance(value, (int, str)) or (isinstance(value, str) and not re.fullmatch(r"[0-9]{1,19}", value)):
        _bad()
    number = int(value)
    if not low <= number <= high:
        _bad()
    return number


def _base(item, raw, service, action, event_type):
    cloud = {"service": service, "action": action, "event_type": event_type, "account_id": _need(item.get("account_id"), ACCOUNT),
             "event_id": hashlib.sha256(raw).hexdigest()[:32]}         # these records carry no identifier of their own
    region = _fits(item.get("region"), REGION)
    if region:
        cloud["region"] = region
    return cloud


def _flow(item, record, raw, ctx):
    """One VPC flow log record: who talked to whom through an interface in a minute, and whether it was let through."""
    action = record.get("action")
    if action not in ("ACCEPT", "REJECT"):
        _bad()
    number = _whole(record.get("protocol"), 0, 255)
    network = {"source": endpoint(record.get("srcaddr"), _whole(record.get("srcport"), 0, 65535)),
               "destination": endpoint(record.get("dstaddr"), _whole(record.get("dstport"), 0, 65535)),
               "protocol": PROTOCOLS.get(number, str(number))}
    cloud = _base(item, raw, "vpc-flow-logs", action, "VpcFlowLog")
    for key, name in (("interface_id", "interface-id"), ("vpc_id", "vpc-id"), ("subnet_id", "subnet-id"), ("instance_id", "instance-id")):
        value = _fits(record.get(name), RESOURCE)
        if value:
            cloud[key] = value
    if record.get("flow-direction") in ("ingress", "egress"):
        cloud["direction"] = record["flow-direction"]
    cloud["packets"], cloud["bytes"] = _whole(record.get("packets")), _whole(record.get("bytes"))
    try:
        end = datetime.fromtimestamp(_whole(record.get("end"), 0, 32503680000), timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        _bad()
    accepted = action == "ACCEPT"
    event = make_event(raw, ctx, "xoc-cloud", discriminator="vpc-flow", timestamp=end, category="cloud", kind="transaction",
                       action=action.lower(), outcome="allowed" if accepted else "blocked", severity=0 if accepted else 40, version=VERSION)
    event["cloud"], event["network"] = cloud, network
    return [event]


def _firewall_alert(item, record, raw, ctx):
    """One Network Firewall alert: a rule of the firewall's stateful engine matched. The same weights as the Core's own IPS."""
    data = record.get("event")
    if not isinstance(data, dict) or data.get("event_type") != "alert" or not isinstance(data.get("alert"), dict):
        _bad()
    alert = data["alert"]
    level, sid = alert.get("severity"), alert.get("signature_id")
    if type(level) is not int or level not in (1, 2, 3) or type(sid) is not int or sid < 0:
        _bad()
    cloud = _base(item, raw, "network-firewall", "alert", "NetworkFirewallAlert")
    http, tls = data.get("http") if isinstance(data.get("http"), dict) else {}, data.get("tls") if isinstance(data.get("tls"), dict) else {}
    protocol = _fits(data.get("app_proto"), PROTOCOL)
    for key, value in (("firewall_name", _fits(record.get("firewall_name"), FIREWALL)), ("availability_zone", _fits(record.get("availability_zone"), REGION)),
                       ("signature", _text(alert.get("signature"), 256)), ("app_protocol", None if protocol == "failed" else protocol),
                       ("hostname", _text(http.get("hostname") or tls.get("sni"), 255))):
        if value:
            cloud[key] = value
    blocked = alert.get("action") == "blocked"
    event = make_event(raw, ctx, "xoc-cloud", discriminator="network-firewall-alert", timestamp=data.get("timestamp"), category="cloud", kind="alert",
                       action="rule-match", outcome="blocked" if blocked else "observed", severity={1: 80, 2: 50, 3: 20}[level], version=VERSION)
    event["cloud"] = cloud
    event["rule"] = {"id": str(sid), "original_severity": str(level)}
    event["network"] = {"source": endpoint(data.get("src_ip"), data.get("src_port")), "destination": endpoint(data.get("dest_ip"), data.get("dest_port"))}
    transport = _fits(data["proto"].lower(), PROTOCOL) if isinstance(data.get("proto"), str) else None
    if transport:
        event["network"]["protocol"] = transport
    return [event]


KINDS = {"vpc-flow": _flow, "network-firewall-alert": _firewall_alert}


def xoc_cloud(raw, ctx):
    item = json_document(raw)
    record = item.get("record") if isinstance(item, dict) else None
    if not isinstance(record, dict):
        raise XocError("unsupported_event", "Cloud items must be {account_id, record}.")
    kind = item.get("kind")
    if kind is not None:
        if not isinstance(kind, str) or kind not in KINDS:
            raise XocError("unsupported_event", "This kind of cloud record is not known to this Core.")
        return KINDS[kind](item, record, raw, ctx)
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
