# edge-ip-rank

Measures how long it takes to set up a connection (TCP connect, then TLS handshake) to candidate hostnames or IP addresses, and ranks them by median latency.

- `edge_ip_rank.py`: command line tool, Python 3.9+, standard library only.
- `index.html`: a single-page explainer with an approximate in-browser measurement.

## Why preferred-IP ranking exists

The IP address a client connects to and the site name it asks for are separate:

1. The client opens TCP to some Cloudflare edge address.
2. It names your domain in the TLS SNI field, and again in the HTTP `Host` header.
3. The Cloudflare edge uses that name to decide which site to serve.

So a client can choose which edge address to connect to while still reaching your own domain. Cloudflare node tools call a well-performing choice the "optimal" or "preferred" IP. Which address is fastest depends on the network you are on, so it has to be measured from there.

To test a candidate IP with your own domain (replace both placeholders):

```sh
python3 edge_ip_rank.py <edge-ip> --sni <your-domain>
```

## What it does not do

- It does not proxy or forward your traffic. In [proxy mode](#http-connect-proxy) it opens a CONNECT tunnel only to time the handshake, then closes it.
- It does not deploy or change anything at Cloudflare.
- It does not need a Cloudflare account or token. The only credentials it uses are those of your own proxy, if it requires them.
- The CLI sends no HTTP request to the target, so it does not check that your site answers correctly through a given IP.
- It does not scan IP ranges. It tests only the targets you give it.

## CLI usage

```sh
python3 edge_ip_rank.py [hosts...] [flags]
python3 edge_ip_rank.py www.cloudflare.com dash.cloudflare.com one.one.one.one --rounds 3
```

With no hosts, it tests `www.cloudflare.com`, `dash.cloudflare.com` and `one.one.one.one`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--port` | `443` | TCP port to connect to |
| `--rounds` | `3` | Connections per target |
| `--timeout` | `5` | Socket timeout in seconds, applied to connect and handshake operations |
| `--sni HOST` | target name | Name sent in TLS SNI and checked against the certificate, for every target |
| `--proxy URL` | from environment | Measure through an HTTP CONNECT proxy: `http://host:port` or `http://user:pass@host:port` |
| `--no-proxy` | off | Always connect directly, ignoring proxy environment variables |
| `--json` | off | Print JSON (fields below plus timestamp in UTC, port, rounds, `proxy` and a method note) |

In direct mode, each target is resolved once, and the first IPv4 address is used (otherwise the first address returned).

If a target is an IP address and `--sni` is not given, no SNI is sent and the certificate hostname is not checked. The certificate chain is still verified, and the output says so. Some servers, Cloudflare included, may refuse a handshake without SNI, so pass `--sni` when testing edge IPs.

The exit code is `0` if at least one target had a successful round, otherwise `1`. Invalid arguments exit with `2`.

## HTTP CONNECT proxy

Some networks block direct outbound connections and require an HTTP proxy. There, an intercepting proxy can make direct attempts fail with errors such as TLS `WRONG_VERSION_NUMBER`.

```sh
python3 edge_ip_rank.py --proxy http://<proxy-host>:<port>
```

If neither `--proxy` nor `--no-proxy` is given, the tool uses `HTTPS_PROXY`, then `https_proxy`, when set. `NO_PROXY` is not consulted; use `--no-proxy` for direct connections. `--proxy` and `--no-proxy` cannot be combined.

For each round the tool connects to the proxy, sends `CONNECT <target>:<port>` (with Basic `Proxy-Authorization` if the URL has credentials), requires a `200` response, then runs the TLS handshake with the target through the tunnel, using the same SNI rules as direct mode.

- `tcp ms` is the TCP connect to the proxy plus the CONNECT round trip.
- `tls ms` is the end-to-end TLS handshake with the target through the tunnel. `total ms` is the sum of the two per round.
- `ip` is shown as `-` (`null` in JSON) because the tool does not resolve the target; the proxy chooses the address. An IP literal target is passed to the proxy as given, so candidate edge IPs can still be tested.
- The output names the proxy as `host:port`. Credentials are never printed. A password typed into `--proxy` can still be seen in shell history and process listings, so prefer the environment variable.
- Numbers include the proxy hop and are not comparable with direct runs.

Only `http://` proxy URLs are supported (a value without a scheme is treated as `http://`, and the port defaults to `80`). Percent-encode special characters in the user name or password. A malformed proxy URL, from the flag or the environment, exits with `2`.

## Browser page

Open `index.html` directly, or serve the folder:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Then visit <http://127.0.0.1:8000/>. Edit the host list and press "Measure in browser".

The page times an HTTPS `fetch` in `no-cors` mode. That includes HTTP and browser overhead, may include DNS lookup, and later rounds may reuse an open connection. It cannot choose which IP to use or set SNI, and it cannot read the HTTP status, so any response counts as success. Treat it as a rough comparison, not the same measurement as the CLI.

The page's default list (`www.cloudflare.com`, `cloudflare.com`, `one.one.one.one`) differs from the CLI defaults, which include `dash.cloudflare.com`. That host sends a cross-origin resource policy that blocks a `no-cors` fetch from another origin, so the page would show it as failed/blocked even when it is reachable. The CLI is not affected.

## Reading the results

| Field (table / JSON) | Meaning |
| --- | --- |
| `ip` / `ip` | Address that was tested; `-` / `null` in proxy mode |
| `ok` / `successes`, `rounds` | Successful rounds out of attempted |
| `tcp ms` / `median_tcp_ms` | Median TCP connect time |
| `tls ms` / `median_tls_ms` | Median TLS handshake time |
| `total ms` / `median_total_ms` | Median of TCP + TLS per round; the ranking key |
| `min ms` / `min_total_ms` | Fastest round |
| `jitter ms` / `jitter_ms` | Slowest total minus fastest total |
| `error` / `error` | Most recent failure, shown even if other rounds succeeded |

Lower median total ranks higher. Targets with no successful round are listed last. Check `ok` as well as the rank: a target that fails some rounds is ranked only on the rounds that worked. Jitter needs at least two successful rounds to mean anything.

## Caveats

- **Anycast.** The same Cloudflare address is announced from many locations, so the default route usually reaches a nearby edge already. A different IP may make no useful difference.
- **ISP variance.** Results depend on your ISP, location and time of day. Rerun before relying on a ranking.
- **Small samples.** Three rounds is a quick check. Use more `--rounds` for a steadier median.
- **Setup time only.** A fast handshake does not imply high throughput or low packet loss.
- **Routing rules still apply.** Choosing an IP does not bypass how Cloudflare routes and filters requests.
- **Browser timing is approximate.** Use the CLI for separate TCP and TLS numbers.
- **Local proxies and VPNs** change the path being measured.

## Sample output

Real run on 20 Dec 2026, 17:26 IST, from a sandbox whose only egress is an HTTP proxy, so this used proxy mode (`HTTPS_PROXY` was set) and the numbers include that proxy hop. The proxy hostname is shortened to `<proxy>`; every number is as printed. On a normal connection with no proxy set, the same command measures direct TCP + TLS and the `ip` column shows the resolved address.

```sh
$ python3 edge_ip_rank.py --rounds 3 --timeout 10
edge-ip-rank  2026-12-20T11:56:37+00:00  port 443  rounds 3
via HTTP proxy <proxy>:3128 (tcp column = TCP+CONNECT to proxy; tls = end-to-end handshake to target)
#  host                 ip   ok  tcp ms  tls ms  total ms  min ms  jitter ms  error
-  -------------------  --  ---  ------  ------  --------  ------  ---------  -----
1  www.cloudflare.com   -   3/3   289.3    42.4     331.6   329.8        5.9
2  dash.cloudflare.com  -   3/3   329.3    43.0     372.3   341.6       32.5
3  one.one.one.one      -   3/3   524.0    45.4     569.4   528.9       46.8
```

## Screenshots

Taken 20 Dec 2026 in headless Chromium, served locally, measuring through the same sandbox egress proxy, so browser numbers include that path and are the approximate fetch timing described above.

![edge-ip-rank page before measuring: explainer diagram showing client, chosen edge IP, TLS SNI and HTTP Host, and Cloudflare edge, plus the host list and Measure in browser button](screenshots/edge-ip-rank-desktop.png)

![edge-ip-rank page after measuring in the browser: one.one.one.one ranked first, then www.cloudflare.com, then cloudflare.com, each 3 of 3 rounds with median milliseconds and relative bars](screenshots/edge-ip-rank-results.png)

![edge-ip-rank page at mobile width: the diagram stacks vertically and the host list, button and notes remain readable without horizontal scrolling](screenshots/edge-ip-rank-mobile.png)
