# FireEye HX Event Collector (Standard Connector)

**Note:** Managed Standard Connector copy - generates synthetic events (10 types, 2 per fetch) with `source`/`integration_origin` = `managed`.

## Commands

- `test-module` - Returns `ok` without any HTTP call.
- `fetch-events` - Emits the next 2 synthetic events in the cycle.
- `fireeye-hx-get-events` - Manual command to fetch events and display them (optionally pushing them with `should_push_events=true`).
