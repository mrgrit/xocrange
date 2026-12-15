#!/usr/bin/env python3
"""Publish bounded, sanitized host observations to the read-only platform volume."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from xocrange.lab import Docker, checked_plan
from xocrange.registry import observe
from xocrange.network_view import observe_network
from xocrange.ui_setup import owned_volume

if os.geteuid() != 0:
    raise SystemExit('Installer-owned host observer requires root')
directory, planned = checked_plan(Path(sys.argv[1]), sys.argv[2])
engine = Docker(directory/'compose.yaml', planned['compose']['name'])
config = owned_volume(engine, planned['compose']['name'], 'platform-config')
output = owned_volume(engine, planned['compose']['name'], 'platform-observation')
registry = json.loads((config/'registry.json').read_text())
if registry['plan_id'] != planned['lock']['plan_id']:
    raise SystemExit('Registry belongs to a different installation plan')


def publish(name, value):
    temporary = output/(name + '.tmp')
    with temporary.open('w') as stream:
        json.dump(value, stream); stream.flush(); os.fsync(stream.fileno())
    os.chown(temporary, 0, 33); temporary.chmod(0o640)
    temporary.replace(output/(name + '.json'))


publish('health', observe(engine, planned['compose']['name'], registry))

# ADR 0025: the last agent tool calls (receipt fields only) for the screen layer of an agent module.
# Read-only and bounded; never blocks the service health.
try:
    from xocrange.agent_activity import recent
    publish('agent-activity', recent())
except Exception:  # noqa: BLE001
    pass


# Where the school's practice cloud is, for the platform's page (ADR 0015 §3). Only an enrolled Core asks Range
# Control, at most once a minute. Never blocks the service health or the network view.
try:
    from xocrange import cloud_pull
    cloud_pull.refresh_access(output/'cloud.json', lambda value: publish('cloud', value))
except Exception:  # noqa: BLE001
    pass
# ADR 0030: what the accounts of this Core's own practice cloud hold (the learner's, and agent modules'), for the
# 6F page. One loopback call per account, no process started; never blocks the service health.
try:
    from xocrange import cloud_pull
    cloud_pull.refresh_resources(output/'cloud-resources.json', lambda value: publish('cloud-resources', value))
except Exception:  # noqa: BLE001
    pass
# Lab switches and routing for the datacenter view (ADR 0010); never blocks the service health.
# Refreshed every NETWORK_SECONDS, not on every 15 s run: one refresh starts dozens of `ip`/`nsenter`
# processes, which were about 40 % of the Sysmon records on a demo Core and slowed SIEM recovery.
NETWORK_SECONDS = 60
try:
    previous = json.loads((output/'network.json').read_text())
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(previous['observed_at'])).total_seconds()
    if previous.get('plan_id') == registry['plan_id'] and 0 <= age < NETWORK_SECONDS - 5:
        raise SystemExit(0)
except (OSError, ValueError, KeyError, TypeError):
    pass
try:
    network = observe_network(engine, planned['compose']['name'], registry['plan_id'])
except Exception as exc:  # noqa: BLE001 - publish an explicit unavailable state instead
    network = {'schema_version': 'xoc.network/0.1.0', 'plan_id': registry['plan_id'], 'unavailable': type(exc).__name__}
publish('network', network)
