#!/usr/bin/env python3
"""
iptvbomb: Daily public IPTV aggregator, normalizer, deduplicator, ffprobe quality verifier & WeCom diff notifier.
Strictly aggregates public sources listed in sources.json (zero private credentials or personal servers).
"""
import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
STATS_FILE = DIST / "stats.json"
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

CORE_CHANNELS = [
    "CCTV-1 综合",
    "CCTV-5 体育",
    "CCTV-5+ 体育赛事",
    "CCTV-6 电影",
    "CCTV-13 新闻",
    "东方卫视",
    "上海新闻综合",
    "第一财经",
    "五星体育",
    "上海都市",
    "纪实人文",
]

GROUP_ORDER = ["央视", "卫视", "上海", "体育", "港澳台", "影视纪录", "地方精选"]

CCTV_NAMES = {
    "1": "CCTV-1 综合", "2": "CCTV-2 财经", "3": "CCTV-3 综艺", "4": "CCTV-4 中文国际",
    "5": "CCTV-5 体育", "5+": "CCTV-5+ 体育赛事", "6": "CCTV-6 电影", "7": "CCTV-7 国防军事",
    "8": "CCTV-8 电视剧", "9": "CCTV-9 纪录", "10": "CCTV-10 科教", "11": "CCTV-11 戏曲",
    "12": "CCTV-12 社会与法", "13": "CCTV-13 新闻", "14": "CCTV-14 少儿", "15": "CCTV-15 音乐",
    "16": "CCTV-16 奥林匹克", "17": "CCTV-17 农业农村", "4K": "CCTV-4K 超高清", "8K": "CCTV-8K 超高清",
}

SHANGHAI_MAP = [
    (r"东方卫视", "东方卫视", "卫视"),
    (r"上海.*新闻综合|新闻综合.*上海|^新闻综合$", "上海新闻综合", "上海"),
    (r"第一财经|上海.*财经", "第一财经", "上海"),
    (r"五星体育|上海.*体育", "五星体育", "上海"),
    (r"上海.*都市|都市频道", "上海都市", "上海"),
    (r"纪实人文|上海.*纪实", "纪实人文", "上海"),
    (r"东方影视|上海.*影视|电视剧频道", "东方影视", "上海"),
    (r"哈哈炫动|炫动卡通", "哈哈炫动", "上海"),
    (r"魔都眼|东方购物|法治天地|上海教育|七彩戏剧|金色学堂", None, "上海"),
]

WEISHI_NAMES = [
    "湖南卫视", "浙江卫视", "江苏卫视", "北京卫视", "广东卫视", "深圳卫视", "山东卫视",
    "安徽卫视", "四川卫视", "辽宁卫视", "天津卫视", "湖北卫视", "河南卫视", "河北卫视",
    "黑龙江卫视", "吉林卫视", "江西卫视", "东南卫视", "云南卫视", "贵州卫视", "重庆卫视",
    "陕西卫视", "山西卫视", "广西卫视", "海南卫视", "甘肃卫视", "青海卫视", "宁夏卫视",
    "新疆卫视", "西藏卫视", "内蒙古卫视", "兵团卫视", "大湾区卫视", "厦门卫视",
]

AD_BLOCK_PATTERNS = re.compile(r"(购物|测试|公告|微信|公众号|扫码|失效|过期|维护|广告|演示|请更新)", re.I)


def is_ipv6_url(url: str) -> bool:
    try:
        host = urllib.parse.urlparse(url).hostname or ""
        if ":" in host:
            ipaddress.IPv6Address(host.strip("[]"))
            return True
    except Exception:
        pass
    return False


def clean_channel_name(raw: str) -> str:
    s = re.sub(r"\[[^\]]*\]|\([^)]*\)|【[^】]*】", "", raw).strip()
    s = re.sub(r"(?i)\b(hd|fhd|uhd|1080p|720p|4k|50fps|ipv4|ipv6|高清|超清|蓝光|标清|备用|主线|线路\d*)\b", "", s)
    s = re.sub(r"\s+", " ", s).strip(" -_|·")
    return s


def normalize_channel(raw_name: str, raw_group: str):
    if not raw_name or AD_BLOCK_PATTERNS.search(raw_name):
        return None, None
    s = clean_channel_name(raw_name)
    if not s:
        return None, None

    # 1. CCTV
    m = re.match(r"(?i)^cctv[\s\-_]*(4k|8k|5\+|1[0-7]|[1-9])(?:$|[^0-9\+])", s)
    if m:
        code = m.group(1).upper()
        if code in CCTV_NAMES:
            return CCTV_NAMES[code], "央视"

    # 2. Shanghai family (high priority so 第一财经 / 上海新闻综合 / 五星体育 never get lost)
    for pat, canon, grp in SHANGHAI_MAP:
        if re.search(pat, s, re.I):
            return (canon or s), grp

    # 3. Provincial Satellite TV
    for ws in WEISHI_NAMES:
        if ws in s or ws.replace("卫视", "") + "卫视" in s:
            return ws, "卫视"

    # 4. Sports
    if re.search(r"(体育|NBA|英超|足球|篮球|赛车|高尔夫|网球|ESPN|Fox Sports|beIN)", s, re.I):
        return s, "体育"

    # 5. HK / Macau / Taiwan
    if re.search(r"(凤凰|翡翠|明珠|TVB|J2|ViuTV|HOY|澳亚|莲花|中天|东森|纬来|民视|台视|华视|中视|三立|公视|HBO|美亚|星卫)", s, re.I):
        return s, "港澳台"

    # 6. Movie / Documentary
    if re.search(r"(CHC|影院|电影|剧场|纪录|探索|Discovery|国家地理|BBC Earth|动画|卡通|少儿)", s, re.I):
        return s, "影视纪录"

    # 7. Clean regional channels (only keep well-known groups to avoid junk spam)
    if any(k in raw_group for k in ["地方", "省级", "广东", "浙江", "江苏", "北京", "湖南", "四川", "山东", "辽宁", "福建", "上海"]):
        return s, "地方精选"

    return None, None


def parse_m3u(text: str, source_meta: dict):
    entries = []
    lines = text.splitlines()
    cur_name, cur_group, cur_logo, cur_tvg_id = "", "", "", ""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith("#EXTINF"):
            gm = re.search(r'group-title="([^"]*)"', line)
            lm = re.search(r'tvg-logo="([^"]*)"', line)
            im = re.search(r'tvg-id="([^"]*)"', line)
            cur_group = gm.group(1).strip() if gm else ""
            cur_logo = lm.group(1).strip() if lm else ""
            cur_tvg_id = im.group(1).strip() if im else ""
            cur_name = line.split(",")[-1].strip()
        elif line.startswith("#"):
            continue
        elif line.startswith(("http://", "https://")) and cur_name:
            # Drop malformed / local / loopback URLs
            if not any(bad in line for bad in ["127.0.0.1", "localhost", "192.168.", "10.0.", "example.com"]):
                canon, grp = normalize_channel(cur_name, cur_group)
                if canon and grp:
                    entries.append({
                        "name": canon,
                        "group": grp,
                        "url": line,
                        "logo": cur_logo,
                        "tvg_id": cur_tvg_id or canon,
                        "priority": source_meta.get("priority", 50),
                        "source": source_meta["id"],
                        "ipv6": is_ipv6_url(line),
                    })
            cur_name = ""
    return entries


def fetch_source(src: dict):
    try:
        req = urllib.request.Request(src["url"], headers={"User-Agent": "okhttp/3.15"})
        with urllib.request.urlopen(req, timeout=15, context=SSL_CTX) as r:
            body = r.read().decode("utf-8", "replace")
        rows = parse_m3u(body, src)
        print(f"[FETCH] {src['id']:18s} -> {len(rows):5d} normalized entries")
        return rows
    except Exception as e:
        print(f"[FETCH] {src['id']:18s} FAILED: {e}")
        return []


def probe_stream(entry: dict, use_ffprobe: bool, timeout_sec: float = 6.0):
    """Verify stream liveness and (when ffprobe is available) ensure BOTH valid video and audio tracks exist."""
    url = entry["url"]
    t0 = time.monotonic()
    # Step 1: Quick HTTP reachability + HLS/binary sanity
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "okhttp/3.15", "Range": "bytes=0-2047"})
        with urllib.request.urlopen(req, timeout=timeout_sec, context=SSL_CTX) as r:
            if r.status not in (200, 206):
                return None
            head = r.read(2048)
            if not head:
                return None
            txt = head.decode("utf-8", "ignore").lstrip()
            if txt.startswith("<!DOCTYPE") or txt.startswith("<html") or "<html" in txt[:200].lower():
                return None
        latency_ms = int((time.monotonic() - t0) * 1000)
    except Exception:
        return None

    width, height, has_video, has_audio = 0, 0, True, True
    if use_ffprobe:
        try:
            cmd = [
                "ffprobe", "-v", "error",
                "-user_agent", "okhttp/3.15",
                "-rw_timeout", str(int(timeout_sec * 1_000_000)),
                "-show_entries", "stream=codec_type,codec_name,width,height",
                "-of", "json", url,
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 2)
            if res.returncode != 0:
                return None
            info = json.loads(res.stdout or "{}")
            streams = info.get("streams", [])
            v_streams = [s for s in streams if s.get("codec_type") == "video" and (s.get("width", 0) or 0) >= 480]
            a_streams = [s for s in streams if s.get("codec_type") == "audio"]
            has_video = len(v_streams) > 0
            has_audio = len(a_streams) > 0
            if not has_video or not has_audio:
                return None  # Reject audio-only black-screen or silent broken streams!
            width = max(s.get("width", 0) for s in v_streams)
            height = max(s.get("height", 0) for s in v_streams)
        except Exception:
            return None

    # Quality score: resolution tier + speed + source priority
    res_bonus = 40 if height >= 2160 else (30 if height >= 1080 else (20 if height >= 720 else 10))
    speed_bonus = max(0, 35 - latency_ms // 120)
    score = res_bonus + speed_bonus + int(entry["priority"] * 0.25)
    enriched = dict(entry)
    enriched.update({"latency_ms": latency_ms, "width": width, "height": height, "score": score})
    return enriched


def write_m3u(path: Path, grouped_channels: dict, epg_url: str):
    lines = [f'#EXTM3U x-tvg-url="{epg_url}"']
    for grp in GROUP_ORDER:
        channels = grouped_channels.get(grp, {})
        for ch_name in sorted(channels.keys(), key=lambda n: (CORE_CHANNELS.index(n) if n in CORE_CHANNELS else 999, n)):
            for item in channels[ch_name]:
                logo = item.get("logo", "")
                tvg_id = item.get("tvg_id", ch_name)
                lines.append(f'#EXTINF:-1 tvg-id="{tvg_id}" tvg-name="{ch_name}" tvg-logo="{logo}" group-title="{grp}",{ch_name}')
                lines.append(item["url"])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_txt(path: Path, grouped_channels: dict):
    lines = []
    for grp in GROUP_ORDER:
        channels = grouped_channels.get(grp, {})
        if not channels:
            continue
        lines.append(f"{grp},#genre#")
        for ch_name in sorted(channels.keys(), key=lambda n: (CORE_CHANNELS.index(n) if n in CORE_CHANNELS else 999, n)):
            for item in channels[ch_name]:
                lines.append(f"{ch_name},{item['url']}")
        lines.append("")
    path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")


def maybe_notify_wecom(webhook: str, prev_stats: dict, new_stats: dict):
    if not webhook:
        return
    prev_total = prev_stats.get("ipv4_channels", 0)
    new_total = new_stats.get("ipv4_channels", 0)
    prev_core = prev_stats.get("core_status", {})
    new_core = new_stats.get("core_status", {})

    delta_pct = abs(new_total - prev_total) / max(prev_total, 1)
    dropped_core = [k for k in CORE_CHANNELS if prev_core.get(k, 0) > 0 and new_core.get(k, 0) == 0]
    recovered_core = [k for k in CORE_CHANNELS if prev_core.get(k, 0) == 0 and new_core.get(k, 0) > 0]

    major = (prev_total > 0 and delta_pct >= 0.10) or bool(dropped_core) or bool(recovered_core)
    if not major:
        print("[WECOM] No major change detected; skipping notification.")
        return

    lines = [
        "iptvbomb 每日直播源巡检重大变动提醒",
        f"巡检时间：{new_stats['updated_at']}",
        f"IPv4 可用频道：{prev_total} -> {new_total}（总线路 {new_stats['ipv4_routes']} 条）",
        f"全量可用频道：{new_stats['all_channels']}（含 IPv6 共 {new_stats['all_routes']} 条）",
    ]
    if dropped_core:
        lines.append("核心台失联：" + "、".join(dropped_core))
    if recovered_core:
        lines.append("核心台恢复：" + "、".join(recovered_core))
    payload = json.dumps({"msgtype": "text", "text": {"content": "\n".join(lines)}}).encode("utf-8")
    try:
        req = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            print(f"[WECOM] Sent alert status={r.status}")
    except Exception as e:
        print(f"[WECOM] Failed: {e}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true", help="Run live HTTP + ffprobe quality check")
    parser.add_argument("--max-per-channel", type=int, default=8)
    parser.add_argument("--workers", type=int, default=24)
    parser.add_argument("--max-probe-per-channel", type=int, default=16)
    args = parser.parse_args()

    cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    epg_url = cfg["epg_urls"][0]
    prev_stats = json.loads(STATS_FILE.read_text(encoding="utf-8")) if STATS_FILE.is_file() else {}

    raw_entries = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for batch in ex.map(fetch_source, cfg["sources"]):
            raw_entries.extend(batch)

    # Deduplicate by URL per channel
    by_channel = defaultdict(list)
    seen_urls = set()
    for e in sorted(raw_entries, key=lambda x: -x["priority"]):
        key = (e["name"], e["url"])
        if key in seen_urls:
            continue
        seen_urls.add(key)
        by_channel[(e["group"], e["name"])].append(e)

    use_ffprobe = args.verify and shutil.which("ffprobe") is not None
    print(f"[MERGE] Unique channels={len(by_channel)} verify={args.verify} ffprobe={use_ffprobe}")

    grouped_ipv4 = defaultdict(lambda: defaultdict(list))
    grouped_all = defaultdict(lambda: defaultdict(list))

    if args.verify:
        probe_queue = []
        for (grp, ch_name), items in by_channel.items():
            # Cap per-channel probe candidates (prioritize IPv4 + high priority sources)
            ipv4_items = [x for x in items if not x["ipv6"]][:args.max_probe_per_channel]
            ipv6_items = [x for x in items if x["ipv6"]][:6]
            probe_queue.extend(ipv4_items + ipv6_items)
        print(f"[VERIFY] Probing {len(probe_queue)} candidate streams with {args.workers} workers...")
        verified = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            for res in ex.map(lambda item: probe_stream(item, use_ffprobe), probe_queue):
                if res is not None:
                    verified.append(res)
        print(f"[VERIFY] Passed={len(verified)}/{len(probe_queue)}")
        by_ch_verified = defaultdict(list)
        for v in verified:
            by_ch_verified[(v["group"], v["name"])].append(v)
        for (grp, ch_name), items in by_ch_verified.items():
            ranked = sorted(items, key=lambda x: (-x["score"], x["latency_ms"]))
            v4 = [x for x in ranked if not x["ipv6"]][:args.max_per_channel]
            if v4:
                grouped_ipv4[grp][ch_name] = v4
            grouped_all[grp][ch_name] = ranked[:args.max_per_channel]

        # Domestic China ISP fallback: US GitHub Actions runners cannot reach domestic-only
        # regional streams (especially 上海新闻综合 / 第一财经 / 五星体育 / 上海都市 / 纪实人文).
        # Preserve top-priority IPv4 candidates when overseas ffprobe yields 0 for CORE_CHANNELS or 上海 group.
        domestic_fallbacks = []
        for (grp, ch_name), items in by_channel.items():
            if (ch_name in CORE_CHANNELS or grp == "上海") and ch_name not in grouped_ipv4[grp]:
                v4_cand = [dict(x, domestic_fallback=True) for x in items if not x["ipv6"]][:4]
                if v4_cand:
                    grouped_ipv4[grp][ch_name] = v4_cand
                    domestic_fallbacks.append(f"{ch_name}({len(v4_cand)})")
                    if ch_name not in grouped_all[grp]:
                        grouped_all[grp][ch_name] = v4_cand
        if domestic_fallbacks:
            print(f"[FALLBACK] Domestic-ISP preserved ({len(domestic_fallbacks)}): " + ", ".join(domestic_fallbacks))
    else:
        for (grp, ch_name), items in by_channel.items():
            v4 = [x for x in items if not x["ipv6"]][:args.max_per_channel]
            if v4:
                grouped_ipv4[grp][ch_name] = v4
            grouped_all[grp][ch_name] = items[:args.max_per_channel]

    DIST.mkdir(parents=True, exist_ok=True)
    write_m3u(DIST / "iptvbomb-ipv4.m3u", grouped_ipv4, epg_url)
    write_m3u(DIST / "iptvbomb-all.m3u", grouped_all, epg_url)
    write_txt(DIST / "iptvbomb-ipv4.txt", grouped_ipv4)

    bj_now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    core_status = {}
    for core in CORE_CHANNELS:
        cnt = sum(len(ch_map.get(core, [])) for ch_map in grouped_ipv4.values())
        core_status[core] = cnt

    new_stats = {
        "updated_at": bj_now,
        "verified": args.verify,
        "ffprobe_enabled": use_ffprobe,
        "ipv4_channels": sum(len(m) for m in grouped_ipv4.values()),
        "ipv4_routes": sum(len(v) for m in grouped_ipv4.values() for v in m.values()),
        "all_channels": sum(len(m) for m in grouped_all.values()),
        "all_routes": sum(len(v) for m in grouped_all.values() for v in m.values()),
        "core_status": core_status,
        "domestic_fallback_channels": domestic_fallbacks if args.verify else [],
    }
    STATS_FILE.write_text(json.dumps(new_stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("[STATS]", json.dumps(new_stats, ensure_ascii=False))
    maybe_notify_wecom(os.environ.get("WECHAT_WEBHOOK_URL", "").strip(), prev_stats, new_stats)


if __name__ == "__main__":
    main()
