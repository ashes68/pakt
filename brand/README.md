# Pakt 品牌视觉规范 v3.0 — 验印 / VERIFIED SEAL

> 一只拉上拉链的文件夹，就是压缩包。
> 第一眼看到的是拉链；再看一眼，拉链头是一把锁；靠近看，纸面左下角还压着一枚封签。

本目录是 **v3.0「验印」** 全套。它在 v2「文件夹 + 拉链」和 v6 C+ 烟熏磨砂玻璃材质上，把 Pakt 的高安全、高隐私做成两枚“长在结构里”的安静标记：

1. **钥匙孔拉片（第一眼）**：拉链头本来就是整只包唯一的“开启机关”。圆形穿绳孔改成经典钥匙孔——没有新增物件、没有放大主形，远看拉头就是一把小锁，近看仍是拉片冲压出的孔。
2. **盲压印封签（第二层）**：在左下纸面留白处压出双圈盾牌对勾——不描边、不上色、不烫金，与纸面同色，只在自然光里靠一明一暗显形。≥128 px 清晰可见，64 px 以下自动淡出，只保留钥匙孔拉头；≤32 px 的紧凑版直接省略封签。

v1 的暖红封签已彻底弃用；v8/v9 的自定义几何字标未采用，字标继续使用 Noto Sans SC SemiBold 600 转曲。

## 概念与分工

- **Pakt（扁平标记）**：无容器、无渐变、无发光；以墨色 / 纸白文件夹 + 拉链带 + 6 齿 + 放大拉头（50×32 滑块 + 26×45 垂片）+ 钥匙孔（r 5.8）+ 左下盲压印双圈盾牌对勾封签（r 12.4 / 9.25）。
- **Opakt（应用图标，C+ 烟熏磨砂玻璃）**：墨色磨砂玻璃圆角包体（232×232 / R54）+ 纸白文件夹 + 8° 抽出纸页（68×82 / R10 / 描边 8）+ 同一组拉链、钥匙孔拉片与盲压印封签（纸面 tone）。
- **上下游同源**：Pakt 闭合、Opakt 抽出纸页；文件夹、拉链带、钥匙孔拉片、封签的几何 1:1 共用。

## 文件清单

| 路径 | 用途 |
|---|---|
| `svg/pakt-mark.svg` | 浅色底主标记（墨色文件夹 + 纸白拉链 + 钥匙孔拉头 + 盲压印封签） |
| `svg/pakt-mark-dark.svg` | 深色底主标记（纸白文件夹 + 墨色拉链 + 纸白反显封签） |
| `svg/pakt-mark-mono-ink.svg` / `-mono-paper.svg` | 单色镂空版（拉链、钥匙孔、封签为负形） |
| `svg/pakt-mark-compact.svg` / `-compact-dark.svg` | 32 网格紧凑标记（≤32 px / favicon / 顶栏；保留钥匙孔，省略封签） |
| `svg/pakt-seal.svg` | 独立「验印」封签 · 单色墨印（用于纸面 / 文档 / 水印） |
| `svg/pakt-seal-dark.svg` | 独立「验印」封签 · 深底纸白线稿 |
| `svg/pakt-seal-emboss.svg` | 独立「验印」封签 · 纸面盲压印（透明底，仅适合纸色背景） |
| `svg/pakt-lockup-horizontal.svg` / `-dark.svg` | 横版组合（标记 + Pakt 字标；字标已转曲） |
| `svg/pakt-github-banner-light.svg` / `-dark.svg` | **GitHub 仓库主页 / 社交预览头图，1280×640** |
| `svg/pakt-github-header-light.svg` / `-dark.svg` | README 顶部横幅，1600×420 |
| `svg/pakt-x-opakt-relationship-light.svg` / `-dark.svg` | Pakt → Opakt 上下游与「验印」细节板，1600×760 |
| `svg/pakt-brand-sheet.svg` | 规范总览板，1600×1420 |
| `png/` | 上述资产的 PNG 导出（标记 256–1024、封签 256/512、横幅 1280/2560、README 横幅 1600/3200、关系板 1600/3200、品牌板预览 1600 宽） |
| `web/` | `pakt-favicon.svg`、16/32/48 PNG、`pakt-favicon.ico` |
| `embed/pakt-mark-inline.html` | 可直接内联的 32 px 紧凑标记片段 |
| `pakt.tokens.json` | 几何、材质、色值、禁用项等机器可读 token |

## 接入方式

```html
<!-- 浅色底（≥48 px 用完整标记，≤32 px 用紧凑版） -->
<img src="brand/svg/pakt-mark.svg" width="48" height="48" alt="Pakt">
<img src="brand/svg/pakt-mark-compact.svg" width="32" height="32" alt="Pakt">

<!-- 深色底务必换用 dark 版本，避免墨色文件夹在深底上消失 -->
<img src="brand/svg/pakt-mark-dark.svg" width="48" height="48" alt="Pakt">
```

- **GitHub 仓库主页头图（社交预览）**：用 `png/pakt-github-banner-dark-2560.png`（或浅色版）上传到仓库 Settings → Social preview（建议 1280×640 的 2×）。
- **README 顶部横幅**：把 `png/pakt-github-header-dark-3200.png`（或浅色版）放在 README 最上方。
- **封签单用**：证件式/文档式场景用 `svg/pakt-seal.svg`（墨）或 `pakt-seal-dark.svg`（纸白）；不要在深色底使用 `pakt-seal-emboss.svg`（会看不见）。

## 使用规范

- **最小尺寸**：完整标记 16 px 起可辨；≤32 px 的 UI / favicon 使用 `*-compact` 版本（5 齿、加粗拉头、钥匙孔保留、封签省略）。
- **封签可见度**：盲压印在 ≥128 px 清晰；64 px 以下自然淡出为纯纸面；小尺寸下不要强行加粗描边去“救”封签。封签只在左下纸面空白处，不要移到拉头、拉链带或纸页上。
- **留白**：标记四边留白不小于画布 12.5%（256 网格下 32 px）；不要裁切文件夹圆角。
- **明暗反转**：浅色底用墨色文件夹 + 纸白拉链；深色底用纸白文件夹 + 墨色拉链 + 纸白反显封签。不要在深色底继续用墨色文件夹。
- **唯一强调色**：拉头（滑块 `#4F8D78` + 垂片 `#7EB8A3`）是扁平标记里唯一的高饱和色块；不要改成暖红、金色或其它颜色。
- **材质边界**：Pakt 平面标记保持扁平、克制，不套磨砂玻璃、不加发光与重投影；烟熏磨砂玻璃只用于 Opakt 应用图标。拉片浅投影与纸面封签属于自然光影，不是装饰特效。
- **不要做**：加暖红 / 金 / 烫金；发光、重渐变、塑料按钮高光；旋转、拉伸文件夹；把拉链或拉头拆掉；把钥匙孔改回普通圆孔；把封签放大成主图形。开口状态属于 Opakt。
- **单色场景**：印刷、水印、单色屏用 `pakt-mark-mono-*.svg`（mask 镂空，背景透明）或独立封签的单色版。

## 色板（取自 Opakt UI 视觉规范 v1，仅用暖灰 / 墨 / 灰绿）

| Token | 浅色底 | 深色底 | 用途 |
|---|---|---|---|
| surface | `#EBE8E1` | `#131514` | 页面底 |
| paper | `#F8F6F1` | `#F8F6F1` | 纸白：深底文件夹、浅底拉链齿、封签高光 |
| ink | `#24221E` | `#ECE8DE` | 墨色：浅底文件夹、深底文字 |
| inkSoft | `#46423A` | `#C8C3B7` | 次级正文 |
| muted | `#7A7468` | `#948E82` | 标注 |
| accent | `#2C5E50` | `#7EB8A3` | 版面强调线 / 标题 |
| accentBright | `#4F8D78` | — | 拉头滑块 |
| accentHigh | `#7EB8A3` | `#A5D8C4` | 拉头垂片 / 深底高光 |
| darkSurfaceEdge | — | `#4A463D` | 深底包体细描边（Opakt 图标共用） |

> 这一版没有 `seal` 红色 token；v1 的暖红封签已彻底弃用。

## 字体

- 字标 **Pakt**：Noto Sans SC SemiBold 600（已转曲，不依赖字体文件）
- 标注 / 微文案：Consolas
- 艺术字（压 / 解）：仿宋（FangSong）

## 交付状态

- 资产直接落在 `pakt/brand/`，**尚未提交、未推送**；`brand/` 在 pakt 仓库中仍为未跟踪目录。
- 本目录由 v2.0 升级为 v3.0「验印」，旧 v2 文件已按同名替换；确认后再提交并上传 / 引用 GitHub 头图。
