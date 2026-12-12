# 触屏按键图标

`docs/TOUCH-CONTROLS.md` 的按键图标：14 枚、24×24 线稿，白色前景 + 透明底，供 IMGUI 当纹理用。

## 文件

| 路径 | 内容 |
| --- | --- |
| `svg/<id>.svg` | 源文件，`stroke="currentColor"`，根元素无 width/height，按需缩放 |
| `png/<id>-64.png`、`png/<id>-128.png` | 白色前景、透明背景的成品 |
| `preview.png` | 全部图标的深色底总览（核对用，可不打包） |

id：`attack` `dodge` `guard` `sheathe` `special` `art1` `art2` `art3` `item` `target` `camera` `run`
`menu` `map`（含义见方案 §4）。

## 规范

- `viewBox="0 0 24 24"`，只含 `path/circle/rect/line/polyline/polygon`。
- 每个图元自带 `stroke="currentColor" stroke-width="2" stroke-linecap="round"
  stroke-linejoin="round"`，`fill="none"`；需要实心点时用 `fill="currentColor"`（目前只有 `dodge`、`map`）。
- 单色、无渐变、无 `<text>`、无 `<image>`、无内嵌 base64，44dp 下能认出。
- 首行注释标明来源：`<!-- touch icon: <id> (MiniMax M4) -->`。

## 生成

由 MiniMax M4 产出 SVG 源码（`litemiyu ask --model opencode-go/minimax-m4`），再用命令行校验与渲染：

```sh
rsvg-convert -w 64 -h 64 svg/attack.svg > png/attack-64.png
rsvg-convert -w 128 -h 128 svg/attack.svg > png/attack-128.png
```

要让模型稳定出图，把需求写成**逐元素坐标清单**（"transcribe these elements exactly, no redesign,
no deliberation"）：它自言自语很长，自由发挥时会在 token 上限处把标签截断。

换主题时整套重做（保持同一套 id 与线宽），不要新旧混用。
