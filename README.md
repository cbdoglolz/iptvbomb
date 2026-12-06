# iptvbomb

每日自动搜集、清洗、去重、合并并做 `ffprobe` 音视频轨校验的公开中文 IPTV 电视直播源仓库（**严格仅聚合公开源，绝不包含任何私人自建源或凭据**）。

## 订阅地址

- **IPv4 精选 M3U（含 EPG 节目单，推荐手机/盒子直连）**：
  `https://raw.githubusercontent.com/cbdoglolz/iptvbomb/main/dist/iptvbomb-ipv4.m3u`
- **IPv4 + IPv6 全量 M3U（含 EPG）**：
  `https://raw.githubusercontent.com/cbdoglolz/iptvbomb/main/dist/iptvbomb-all.m3u`
- **TVBox TXT 兼容格式**：
  `https://raw.githubusercontent.com/cbdoglolz/iptvbomb/main/dist/iptvbomb-ipv4.txt`

## 自动化能力

1. **多源聚合并去重**：整合 `suxuang/myIPTV`、`Guovin/iptv-api`、`Kimentanm/aptv`、`YueChan/Live`、`fanmingming/live`、`iptv-org/cn` 等公开维护源，按「央视 / 卫视 / 上海 / 体育 / 港澳台 / 影视纪录 / 地方精选」统一频道名与分组。
2. **真流质检（消灭黑屏/有音无画）**：每日 GitHub Actions 自动使用 `ffprobe` 校验每路流同时具备有效视频轨与音频轨，按分辨率与首包延迟排序保留每台 Top 8。
3. **重大变化推送企业微信**：在仓库 `Settings → Secrets and variables → Actions` 配置 `WECHAT_WEBHOOK_URL` 后，仅当频道存活数波动 ≥ 10% 或核心台（CCTV-1/5/6/13、东方卫视、上海新闻综合、第一财经、五星体育等）失联/恢复时自动推送变动摘要。
