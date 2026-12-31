#!/usr/bin/env python3
"""
Ptvbox Daily Public-Source Patrol, RSA-SHA256 Signer & Link-Free WeCom Digest (v1.2.0)

Reads public-sources-registry.json, probes all 8 domains concurrently with
structural validation, latency measurement, Cloudflare challenge detection,
optional domain-feed lookup, backup promotion, and day-over-day comparison
against the previous health-report.json.

Emits:
  - <out-dir>/manifest-v2.json
  - <out-dir>/manifest-v2.sig      (Base64 SHA256withRSA, when private key provided)
  - <out-dir>/health-report.json   (with perEntry history for next-day diff)
  - optional --summary-out <path>  (strictly link-free Chinese WeCom digest)
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CF_MARKERS = (
    "just a moment...",
    "cf-chl-",
    "challenge-platform",
    "attention required! | cloudflare",
)
BJ_TZ = dt.timezone(dt.timedelta(hours=8))
URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def classify_failure(detail: str) -> str:
    low = detail.lower()
    if "cf-challenge" in low or "http 403" in low:
        return "cf_403"
    if any(k in low for k in ("timeout", "urlerror", "sslerror", "gaierror", "connection", "reset", "eof", "oserror")):
        return "timeout_dns"
    if any(k in low for k in ("http 5", "http 4", "non-json", "non-m3u", "empty-html", "api-error", "api-code")):
        return "http_5xx_or_body"
    return "other"


def probe_url(
    url: str,
    expect: str,
    timeout: float = 10.0,
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool, str, int]:
    t0 = time.perf_counter()
    if not url.startswith("https://"):
        return False, "non-https", 0
    ctx = ssl.create_default_context()
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if isinstance(extra_headers, dict):
        for hk, hv in extra_headers.items():
            if isinstance(hk, str) and isinstance(hv, str) and "\r" not in hv and "\n" not in hv:
                headers[hk] = hv
    data = None
    if expect == "graphql":
        headers["Content-Type"] = "application/json"
        data = json.dumps({"query": "{ Page(perPage: 1) { media(type: ANIME) { id } } }"}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            code = getattr(resp, "status", 200)
            body = resp.read(65536).decode("utf-8", errors="ignore")
            ms = int(round((time.perf_counter() - t0) * 1000))
            low = body.lower()
            if any(m in low for m in CF_MARKERS):
                return False, f"HTTP {code} CF-Challenge", ms
            if code < 200 or code >= 400:
                return False, f"HTTP {code}", ms
            if expect in ("json", "graphql"):
                s = body.lstrip()
                if not (s.startswith("{") or s.startswith("[")):
                    return False, f"HTTP {code} non-json", ms
                try:
                    parsed = json.loads(s)
                except Exception:
                    parsed = None
                if isinstance(parsed, dict):
                    err_code = parsed.get("errorCode")
                    if parsed.get("success") is False or (isinstance(err_code, int) and err_code in (401, 403, 429, 500, 502, 503)):
                        tag = err_code if err_code not in (None, 0) else "false"
                        return False, f"HTTP {code} api-error-{tag}", ms
                    api_code = parsed.get("code")
                    msg_low = str(parsed.get("msg") or "").strip().lower()
                    if (isinstance(api_code, int) and api_code in (-412, -403, -400, 103, 112, 429)) or msg_low in ("need_login", "invalid_request", "rate_limit_exceeded"):
                        return False, f"HTTP {code} api-code-{api_code or msg_low}", ms
                    if "cards" in parsed and isinstance(parsed.get("cards"), list) and len(parsed["cards"]) == 0:
                        return False, f"HTTP {code} empty-cards", ms
                elif expect == "json" and isinstance(parsed, list) and len(parsed) == 0:
                    return False, f"HTTP {code} empty-json-list", ms
            elif expect == "m3u":
                if "#EXTM3U" not in body and "#EXTINF" not in body:
                    return False, f"HTTP {code} non-m3u", ms
            elif expect == "html":
                if len(body.strip()) < 64:
                    return False, f"HTTP {code} empty-html", ms
            return True, f"HTTP {code}", ms
    except urllib.error.HTTPError as e:
        ms = int(round((time.perf_counter() - t0) * 1000))
        if expect in ("any", "json") and e.code in (401, 405):
            return True, f"HTTP {e.code} reachable", ms
        return False, f"HTTP {e.code}", ms
    except Exception as e:
        ms = int(round((time.perf_counter() - t0) * 1000))
        return False, f"ERR {type(e).__name__}", ms


def load_domain_feed(timeout: float = 8.0) -> dict[str, str]:
    url = "https://raw.githubusercontent.com/phisher98/TVVVV/main/domains.json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read(131072).decode("utf-8"))
            if isinstance(raw, dict):
                return {
                    str(k).lower(): str(v).strip().rstrip("/")
                    for k, v in raw.items()
                    if isinstance(v, str) and v.startswith("https://")
                }
    except Exception:
        pass
    return {}


def probe_entry(entry: dict[str, Any], domain_feed: dict[str, str], skip_network: bool, timeout: float) -> dict[str, Any]:
    primary = str(entry.get("primary", "")).strip()
    backups = [str(b).strip() for b in entry.get("backups", []) if isinstance(b, str) and b.strip().startswith("https://")]
    feed_key = str(entry.get("domainFeedKey", "")).strip().lower()
    if feed_key and feed_key in domain_feed:
        candidate = domain_feed[feed_key]
        if candidate != primary and candidate not in backups:
            backups.insert(0, candidate)

    probe_path = str(entry.get("probePath", "")).strip()
    expect = str(entry.get("expect", "any")).strip()

    if skip_network:
        return {
            **entry,
            "activeUrl": primary,
            "backups": backups,
            "status": "green",
            "detail": "dry-run",
            "latencyMs": 0,
            "failCategory": "",
        }

    def full_url(base: str, override_path: str | None = None) -> str:
        p = probe_path if override_path is None else override_path.strip()
        if not p:
            return base
        if p.startswith("?"):
            return base.rstrip("/") + p
        return base.rstrip("/") + "/" + p.lstrip("/")

    primary_headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else None
    backup_headers_map = entry.get("backupHeaders") if isinstance(entry.get("backupHeaders"), dict) else {}
    backup_paths_map = entry.get("backupProbePaths") if isinstance(entry.get("backupProbePaths"), dict) else {}
    backup_expects_map = entry.get("backupExpects") if isinstance(entry.get("backupExpects"), dict) else {}

    ok, detail, ms = probe_url(full_url(primary), expect, timeout=timeout, extra_headers=primary_headers)
    if ok:
        return {
            **entry,
            "activeUrl": primary,
            "backups": backups,
            "status": "green",
            "detail": detail,
            "latencyMs": ms,
            "failCategory": "",
        }

    for b in backups:
        b_headers = backup_headers_map.get(b) if isinstance(backup_headers_map.get(b), dict) else None
        b_path = backup_paths_map.get(b) if isinstance(backup_paths_map.get(b), str) else None
        b_expect = str(backup_expects_map.get(b) or expect).strip()
        bok, bdetail, bms = probe_url(full_url(b, b_path), b_expect, timeout=timeout, extra_headers=b_headers)
        if bok:
            return {
                **entry,
                "activeUrl": b,
                "backups": backups,
                "status": "yellow",
                "detail": f"primary={detail}; promoted={bdetail}",
                "latencyMs": bms,
                "failCategory": "",
            }

    return {
        **entry,
        "activeUrl": primary,
        "backups": backups,
        "status": "red",
        "detail": detail,
        "latencyMs": ms,
        "failCategory": classify_failure(detail),
    }


def sign_and_verify(payload_bytes: bytes, private_pem: str, public_pem_path: Path) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    priv = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    sig = priv.sign(payload_bytes, padding.PKCS1v15(), hashes.SHA256())
    if public_pem_path.is_file():
        pub = serialization.load_pem_public_key(public_pem_path.read_bytes())
        pub.verify(sig, payload_bytes, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii")


def fmt_delta(val: int, suffix: str = "") -> str:
    if val > 0:
        return f"+{val}{suffix}"
    if val < 0:
        return f"{val}{suffix}"
    return f"持平"


def sanitize_link_free(text: str) -> str:
    cleaned = URL_RE.sub("[已省略]", text)
    assert "http://" not in cleaned.lower() and "https://" not in cleaned.lower()
    return cleaned


def build_wecom_summary(report: dict[str, Any], signed: bool) -> str:
    bj_time = report.get("generatedAtBeijing", "")
    totals = report.get("totals", {})
    green = int(totals.get("green", 0))
    yellow = int(totals.get("yellow", 0))
    red = int(totals.get("red", 0))
    total = green + yellow + red
    reach_pct = float(report.get("reachabilityPct", 0.0))
    avg_ms = int(report.get("avgLatencyMs", 0))
    rev_short = str(report.get("revision", ""))[:10]

    diff = report.get("dayOverDay")
    lines = [f"【Ptvbox 每日源巡检日报 · {bj_time}】"]

    if diff and diff.get("hasPrevious"):
        g_d = fmt_delta(int(diff.get("greenDelta", 0)))
        y_d = fmt_delta(int(diff.get("yellowDelta", 0)))
        r_d = fmt_delta(int(diff.get("redDelta", 0)))
        prev_reach = float(diff.get("prevReachabilityPct", reach_pct))
        r_pct_d = round(reach_pct - prev_reach, 1)
        r_pct_str = f"+{r_pct_d}%" if r_pct_d > 0 else (f"{r_pct_d}%" if r_pct_d < 0 else "持平")
        prev_ms = int(diff.get("prevAvgLatencyMs", avg_ms))
        lines.append(f"总览：{total} 项公开源｜正常 {green}（{g_d}）｜已切备 {yellow}（{y_d}）｜异常 {red}（{r_d}）")
        lines.append(f"网络通断率：{reach_pct:.1f}%（昨日 {prev_reach:.1f}%，{r_pct_str}）｜平均响应 {avg_ms}ms（昨日 {prev_ms}ms）")
    else:
        lines.append(f"总览：{total} 项公开源｜正常 {green}｜已切备 {yellow}｜异常 {red}（首次基线建档，次日起输出日环比）")
        lines.append(f"网络通断率：{reach_pct:.1f}%｜平均响应 {avg_ms}ms")

    lines.append(f"热切清单：{'RSA-2048 已签发并刷新缓存' if signed else '未配置私钥（仅生成报告）'}（版本 {rev_short}）")

    crit_red = report.get("criticalRed") or []
    if isinstance(crit_red, list) and crit_red:
        lines.append("")
        lines.append(f"【⚠ 关键源异常告警（共 {len(crit_red)} 项）】")
        for item in crit_red[:8]:
            lines.append(f"• {item}")
        if len(crit_red) > 8:
            lines.append(f"• 其余 {len(crit_red) - 8} 项请查看巡检报告")

    per_entry_map = report.get("perEntry") if isinstance(report.get("perEntry"), dict) else {}
    promoted_yellow = [
        f"{v.get('label', k)}（{v.get('detail', '已切备')}）"
        for k, v in per_entry_map.items()
        if isinstance(v, dict) and v.get("status") == "yellow"
    ]
    if promoted_yellow:
        lines.append("")
        lines.append(f"【已自动切换备用线路（共 {len(promoted_yellow)} 项）】")
        for item in promoted_yellow[:8]:
            lines.append(f"• {item}")
        if len(promoted_yellow) > 8:
            lines.append(f"• 其余 {len(promoted_yellow) - 8} 项请查看巡检报告")

    if diff and diff.get("hasPrevious"):
        newly_broken = diff.get("newlyBroken", [])
        newly_backup = diff.get("newlyBackup", [])
        newly_recovered = diff.get("newlyRecovered", [])
        lines.append("")
        lines.append("【较昨日变化】")
        if not newly_broken and not newly_backup and not newly_recovered:
            lines.append(f"• 全部 {total} 项源状态与昨日一致，无新增故障或切换。")
        else:
            if newly_broken:
                shown = "、".join(f"{x['label']}({x['reason']})" for x in newly_broken[:5])
                more = f" 等{len(newly_broken)}项" if len(newly_broken) > 5 else ""
                lines.append(f"• 新增故障（{len(newly_broken)}）：{shown}{more}")
            if newly_backup:
                shown = "、".join(x["label"] for x in newly_backup[:5])
                more = f" 等{len(newly_backup)}项" if len(newly_backup) > 5 else ""
                lines.append(f"• 自动切备（{len(newly_backup)}）：{shown}{more}")
            if newly_recovered:
                shown = "、".join(x["label"] for x in newly_recovered[:5])
                more = f" 等{len(newly_recovered)}项" if len(newly_recovered) > 5 else ""
                lines.append(f"• 故障恢复（{len(newly_recovered)}）：{shown}{more}")

    fc = report.get("failCategories", {})
    if red > 0:
        lines.append("")
        lines.append(f"【异常原因分布（共 {red} 项）】")
        parts = []
        if fc.get("timeout_dns", 0):
            parts.append(f"超时/DNS {fc['timeout_dns']}")
        if fc.get("cf_403", 0):
            parts.append(f"CF/403拦截 {fc['cf_403']}")
        if fc.get("http_5xx_or_body", 0):
            parts.append(f"5xx/格式异常 {fc['http_5xx_or_body']}")
        if fc.get("other", 0):
            parts.append(f"其他 {fc['other']}")
        lines.append("• " + " ｜ ".join(parts) if parts else "• 暂无明细")

    doms = report.get("domainsSummary", [])
    if doms:
        lines.append("")
        lines.append("【8 大域健康速览】")
        for d in doms:
            g, y, r = d["green"], d["yellow"], d["red"]
            tot = g + y + r
            extra = f" / 切备{y}" if y > 0 else ""
            err_s = f" / 异常{r}" if r > 0 else ""
            lines.append(f"• {d['label']}：{g}/{tot} 正常{extra}{err_s}（均 {d['avgLatencyMs']}ms）")

    iptv = report.get("iptvStats")
    if isinstance(iptv, dict) and iptv.get("ipv4_channels") is not None:
        ch = int(iptv["ipv4_channels"])
        rt = int(iptv.get("ipv4_routes", 0))
        d_str = ""
        if diff and diff.get("hasPrevious") and diff.get("iptvChannelDelta") is not None:
            d_str = f"，较昨日 {fmt_delta(int(diff['iptvChannelDelta']))}"
        lines.append(f"• 凌晨 IPTV 汇总：IPv4 有效频道 {ch} 路 / {rt} 线路{d_str}")

    text = sanitize_link_free("\n".join(lines))
    # Keep safely within WeCom 2048-byte text limit
    encoded = text.encode("utf-8")
    if len(encoded) > 1950:
        text = encoded[:1920].decode("utf-8", errors="ignore").rstrip() + "\n…（已精简）"
    return text


def send_wecom_text(content: str) -> int:
    webhook = os.environ.get("PTVBOX_WECHAT_WEBHOOK_URL", "").strip()
    if not webhook:
        print("WECOM_SKIPPED=not_configured")
        return 0
    safe_text = sanitize_link_free(content)
    payload = json.dumps({"msgtype": "text", "text": {"content": safe_text}}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = json.loads(resp.read(16384).decode("utf-8", errors="ignore"))
        errcode = int(body.get("errcode", -1))
        if errcode != 0:
            raise RuntimeError(f"WeCom webhook rejected errcode={errcode} errmsg={body.get('errmsg', '')}")
    print("WECOM_SENT=ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Ptvbox public-source patrol, RSA-SHA256 signer & WeCom digest")
    ap.add_argument("--registry", default="app/src/main/assets/public-sources-registry.json")
    ap.add_argument("--public-key", default="app/src/main/assets/ptvbox-patrol-public.pem")
    ap.add_argument("--private-key", default="", help="Path to PEM private key (or set PATROL_SIGNING_PRIVATE_KEY_PEM)")
    ap.add_argument("--out-dir", default="dist/ptvbox")
    ap.add_argument("--prev-report", default="", help="Optional previous health-report.json path (defaults to <out-dir>/health-report.json)")
    ap.add_argument("--iptv-stats", default="", help="Optional iptvbomb dist/stats.json path")
    ap.add_argument("--summary-out", default="", help="Optional file path to write link-free WeCom digest text")
    ap.add_argument("--notify-wecom", action="store_true", help="Send WeCom digest immediately via PTVBOX_WECHAT_WEBHOOK_URL")
    ap.add_argument("--send-wecom-file", default="", help="Only send an already-generated summary file via PTVBOX_WECHAT_WEBHOOK_URL")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--skip-network", action="store_true", help="Skip live HTTP probes (for offline sign/verify dry-run)")
    args = ap.parse_args()

    if args.send_wecom_file:
        text = Path(args.send_wecom_file).read_text(encoding="utf-8")
        return send_wecom_text(text)

    out_dir = Path(args.out_dir)
    prev_path = Path(args.prev_report) if args.prev_report else (out_dir / "health-report.json")
    prev_report: dict[str, Any] = {}
    if prev_path.is_file():
        try:
            prev_report = json.loads(prev_path.read_text(encoding="utf-8"))
        except Exception:
            prev_report = {}

    iptv_stats: dict[str, Any] | None = None
    if args.iptv_stats and Path(args.iptv_stats).is_file():
        try:
            raw_iptv = json.loads(Path(args.iptv_stats).read_text(encoding="utf-8"))
            iptv_stats = {
                "updated_at": raw_iptv.get("updated_at", ""),
                "ipv4_channels": raw_iptv.get("ipv4_channels"),
                "ipv4_routes": raw_iptv.get("ipv4_routes"),
            }
        except Exception:
            iptv_stats = None

    reg_path = Path(args.registry)
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    domain_feed = {} if args.skip_network else load_domain_feed(timeout=min(args.timeout, 8.0))

    out_domains = []
    domains_summary = []
    per_entry: dict[str, dict[str, Any]] = {}
    critical_red = []
    totals = {"green": 0, "yellow": 0, "red": 0}
    fail_categories = {"timeout_dns": 0, "cf_403": 0, "http_5xx_or_body": 0, "other": 0}
    ok_latencies: list[int] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for dom in reg.get("domains", []):
            entries = dom.get("entries", [])
            futs = [pool.submit(probe_entry, e, domain_feed, args.skip_network, args.timeout) for e in entries]
            probed = [f.result() for f in futs]
            dg = dy = dr = 0
            dom_lats: list[int] = []
            manifest_entries = []
            for p in probed:
                st = p["status"]
                totals[st] = totals.get(st, 0) + 1
                if st == "green":
                    dg += 1
                    dom_lats.append(int(p.get("latencyMs", 0)))
                    ok_latencies.append(int(p.get("latencyMs", 0)))
                elif st == "yellow":
                    dy += 1
                    dom_lats.append(int(p.get("latencyMs", 0)))
                    ok_latencies.append(int(p.get("latencyMs", 0)))
                else:
                    dr += 1
                    fc = p.get("failCategory") or "other"
                    fail_categories[fc] = fail_categories.get(fc, 0) + 1
                    if p.get("critical"):
                        critical_red.append(f"{dom['id']}/{p['id']}: {p['detail']}")

                per_entry[p["id"]] = {
                    "label": p.get("label", p["id"]),
                    "domainId": dom["id"],
                    "status": st,
                    "latencyMs": int(p.get("latencyMs", 0)),
                    "detail": p.get("detail", ""),
                    "failCategory": p.get("failCategory", ""),
                }
                # Keep manifest-v2.json clean & 100% compatible with SourcePatrolRegistry120
                manifest_entries.append({
                    "id": p["id"],
                    "label": p["label"],
                    "primary": p["primary"],
                    "activeUrl": p["activeUrl"],
                    "backups": p["backups"],
                    "status": p["status"],
                    "detail": p["detail"],
                })

            out_domains.append({"id": dom["id"], "label": dom["label"], "entries": manifest_entries})
            domains_summary.append({
                "id": dom["id"],
                "label": dom["label"],
                "green": dg,
                "yellow": dy,
                "red": dr,
                "avgLatencyMs": int(round(sum(dom_lats) / len(dom_lats))) if dom_lats else 0,
            })

    now_utc = dt.datetime.now(dt.timezone.utc)
    now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    now_bj = now_utc.astimezone(BJ_TZ).strftime("%Y-%m-%d %H:%M")

    manifest_core = {
        "schema": 2,
        "version": int(reg.get("version", 1)),
        "generatedAt": now_iso,
        "minClient": str(reg.get("minClient", "1.2.0")),
        "domains": out_domains,
    }
    rev_hash = hashlib.sha256(
        json.dumps(manifest_core["domains"], ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    seasonal_overrides = reg.get("seasonalOverrides") if isinstance(reg.get("seasonalOverrides"), list) else []
    manifest = {
        "schema": manifest_core["schema"],
        "version": manifest_core["version"],
        "revision": rev_hash,
        "generatedAt": manifest_core["generatedAt"],
        "minClient": manifest_core["minClient"],
        "seasonalOverrides": seasonal_overrides,
        "domains": manifest_core["domains"],
    }

    total_entries = totals["green"] + totals["yellow"] + totals["red"]
    reach_pct = round(((totals["green"] + totals["yellow"]) / total_entries) * 100.0, 1) if total_entries else 0.0
    avg_latency_ms = int(round(sum(ok_latencies) / len(ok_latencies))) if ok_latencies else 0

    prev_entries = prev_report.get("perEntry") if isinstance(prev_report.get("perEntry"), dict) else None
    day_over_day: dict[str, Any] = {"hasPrevious": False}
    if prev_entries:
        prev_totals = prev_report.get("totals", {})
        newly_broken = []
        newly_backup = []
        newly_recovered = []
        still_broken = 0
        for eid, cur in per_entry.items():
            old = prev_entries.get(eid)
            if not isinstance(old, dict):
                continue
            old_st = old.get("status", "")
            cur_st = cur["status"]
            if old_st in ("green", "yellow") and cur_st == "red":
                newly_broken.append({"id": eid, "label": cur["label"], "reason": cur["detail"]})
            elif old_st != "yellow" and cur_st == "yellow":
                newly_backup.append({"id": eid, "label": cur["label"], "reason": cur["detail"]})
            elif old_st == "red" and cur_st in ("green", "yellow"):
                newly_recovered.append({"id": eid, "label": cur["label"]})
            elif old_st == "red" and cur_st == "red":
                still_broken += 1

        prev_iptv_ch = (prev_report.get("iptvStats") or {}).get("ipv4_channels")
        cur_iptv_ch = (iptv_stats or {}).get("ipv4_channels")
        iptv_delta = (int(cur_iptv_ch) - int(prev_iptv_ch)) if (prev_iptv_ch is not None and cur_iptv_ch is not None) else None

        day_over_day = {
            "hasPrevious": True,
            "prevGeneratedAt": prev_report.get("generatedAt", ""),
            "greenDelta": totals["green"] - int(prev_totals.get("green", 0)),
            "yellowDelta": totals["yellow"] - int(prev_totals.get("yellow", 0)),
            "redDelta": totals["red"] - int(prev_totals.get("red", 0)),
            "prevReachabilityPct": float(prev_report.get("reachabilityPct", reach_pct)),
            "prevAvgLatencyMs": int(prev_report.get("avgLatencyMs", avg_latency_ms)),
            "newlyBroken": newly_broken,
            "newlyBackup": newly_backup,
            "newlyRecovered": newly_recovered,
            "stillBrokenCount": still_broken,
            "iptvChannelDelta": iptv_delta,
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    (out_dir / "manifest-v2.json").write_bytes(manifest_bytes)

    private_pem = os.environ.get("PATROL_SIGNING_PRIVATE_KEY_PEM", "").strip()
    if not private_pem and args.private_key:
        private_pem = Path(args.private_key).read_text(encoding="utf-8").strip()

    signed = False
    if private_pem:
        sig_b64 = sign_and_verify(manifest_bytes, private_pem, Path(args.public_key))
        (out_dir / "manifest-v2.sig").write_text(sig_b64 + "\n", encoding="utf-8")
        signed = True

    health_report: dict[str, Any] = {
        "generatedAt": now_iso,
        "generatedAtBeijing": now_bj,
        "revision": rev_hash,
        "signed": signed,
        "totals": totals,
        "reachabilityPct": reach_pct,
        "avgLatencyMs": avg_latency_ms,
        "failCategories": fail_categories,
        "criticalRedCount": len(critical_red),
        "criticalRed": critical_red,
        "domainsSummary": domains_summary,
        "iptvStats": iptv_stats,
        "dayOverDay": day_over_day,
        "perEntry": per_entry,
    }
    (out_dir / "health-report.json").write_text(
        json.dumps(health_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    summary_text = build_wecom_summary(health_report, signed=signed)
    if args.summary_out:
        sp = Path(args.summary_out)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(summary_text + "\n", encoding="utf-8")
    if args.notify_wecom:
        send_wecom_text(summary_text)

    print(
        f"PATROL_DONE revision={rev_hash[:10]} green={totals['green']} "
        f"yellow={totals['yellow']} red={totals['red']} reach={reach_pct}% "
        f"avg_ms={avg_latency_ms} critical_red={len(critical_red)} signed={signed}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
