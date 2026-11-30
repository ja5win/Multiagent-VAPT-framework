# Lab Troubleshooting

## Stale bridge routes after a rebuild

If the Docker lab is wiped and re-created with `lab/up.sh`, stale bridge
interfaces from the old networks can keep dead routes that shadow the live
ones. Host and container traffic to `10.10.x.0/24` can then black-hole.

Check for downed bridge interfaces:

```bash
ip route | grep 10.10.
ip -br link | awk '$2=="DOWN" && $1 ~ /^br-/'
```

Delete only orphaned bridges from deleted Compose projects:

```bash
sudo ip link delete br-<id>
```

Then rebuild and verify the lab:

```bash
./lab/up.sh
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
```

The smoke test must print:

```text
SMOKE: 22 passed, 0 failed
```

Do not run live pipeline tests until that check passes.

## WAF container health status

The `mf-waf-01` container may show Docker health `unhealthy` because its local
health check probes the wrong scheme or port. This does not necessarily mean
the WAF is broken: the smoke test exercises the real WAF pass/block matrix. If
the WAF tests pass, the health label is cosmetic; if they fail, inspect
`docker logs mf-waf-01` before changing any rules.
