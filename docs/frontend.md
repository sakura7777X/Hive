# Hive 前端工具说明

Dec 12, 2026

## 1 一句话总结

界面用四件现成的工具拼起来：Tailwind CSS 是尺子，shadcn/ui 是可以改的家具图纸，Lucide 是图标库，Emil 的技能包是教 agent 审美的老师。前三样会进到成品里，第四样只装给做界面的 agent 用。

| 工具 | 打个比方 | 管什么 | 进不进成品 |
| --- | --- | --- | --- |
| Tailwind CSS | 统一的尺子 | 颜色、间距、字号、深浅色主题 | 进 |
| shadcn/ui | 可以改的家具图纸 | 按钮、卡片、开关、表格、弹窗等现成部件 | 进（代码直接放进项目） |
| Lucide | 画风统一的图标库 | 服务器、CPU、文件夹、盾牌等图标 | 进 |
| Emil 技能包 | 审美和动效老师 | 教 agent 把动效和细节做好 | 不进，只装给 agent |

安装不用你动手：把这份文档交给 Claude Code，它照第 3 节自己下载装好。

## 2 逐个说明

### 2.1 Tailwind CSS：统一的尺子

- **是什么**：把颜色、间距、字号定成一套固定的“刻度”，界面代码直接用这些刻度。Windows、macOS 和网页版（iPhone 上也用网页版）用同一把尺子，自然长得一样。官方文档当前是 v4.3，MIT 许可。
- **本项目里做什么**：定义“深空控制台”主题：深色底、一个强调色、状态用的绿/琥珀/红/灰、圆角和字体，同时支持深浅两种主题。
- **要注意**：[v4 要求浏览器至少 Chrome 111、Safari 16.4、Firefox 128](https://tailwindcss.com/docs/compatibility)。Windows 用系统自带、会自动更新的 Edge 内核（WebView2），但[旧版 Windows 上这个组件可能装不上](https://easytier.cn/en/guide/installation_gui.html)，所以安装包要自带。苹果设备用系统的 Safari 内核，低于 iOS 16.4 时界面可能略走样，但[从 v4.1 起至少能正常使用](https://tailwindcss.com/blog/tailwindcss-v4-1)。

### 2.2 shadcn/ui：可以改的家具图纸

- **是什么**：一套做好的界面部件（按钮、卡片、开关、表格、弹窗、侧边栏、提示条等）。它不是装上就动不了的成品，而是把源码直接放进我们的项目，想怎么改就怎么改。MIT 许可。
- **本项目里做什么**：看板的设备卡片、授权开关、文件和审计日志表格、审批弹窗、侧边导航、右下角提示。X 和 C 的 App 用同一套部件，看起来同样完整。
- **好用的地方**：官网有个[“创建”页面](https://ui.shadcn.com/docs/installation/vite)，可以点选颜色、字体、圆角、图标，生成一串预设代码。你想自己挑风格时，把这串代码交给 Claude Code，一条命令就套用整套风格。
- **要注意**：默认样子现在满大街都是，第一步就要换成我们自己的主题。它支持两种“底座”（Radix 或 Base UI），选一种就别混用，本项目用 Radix。

### 2.3 Lucide：画风统一的图标库

- **是什么**：一千六到两千多个线条风格的图标，ISC 许可，个人和商用都免费，有现成的 React 版本（lucide-react）。shadcn/ui 默认也用它。
- **本项目里做什么**：设备类型（服务器、电脑、手机）、状态、文件、权限、钥匙、盾牌、地球等图标。
- **要注意**：所有图标只从 Lucide 取，不混用别家风格不同的图标；实在缺的，按 Lucide 的线条规格自己画。

### 2.4 Emil 的技能包：给 agent 的审美老师

- **是什么**：Emil Kowalski 把在 Vercel、Linear 等公司做界面的经验写成一组 agent 技能，专门改善 AI 做出来的动效和设计。MIT 许可，支持 Claude Code。
- **本项目里做什么**：装给负责界面的 agent。最常用的几个：
  - emil-design-eng：总纲，做任何界面前先读。
  - review-animations：严格检查动效，防止花哨过头。
  - break-ui：用极端数据压测界面，比如 50 台设备全亮红灯、设备名超长。
  - learn-taste：把你提过的修改意见整理成 DESIGN.md 里的规则，你说一次它就记住。
  - apple-design、mobile-native：让网页版在 iPhone 上用起来像原生 App。
  - ask-sonner：提示条（Sonner）的用法。
- **要注意**：它只教“怎么做”，不往成品里加代码。看板以信息为主，动效要克制。

另外，shadcn/ui 自己也出了给 agent 的技能包，能让 agent 更会用它的命令和部件，一起装上（第 3 节第 5 步）。

## 3 给 Claude Code 的安装步骤

下面的命令在 2026 年 12 月对照官方文档核对过。动手前先看一眼官方文档有没有变，有变化以官方为准。仓库结构按方案第 17.2 节：共用界面放 `apps/ui`，桌面外壳放 `apps/desktop`，网页入口放 `apps/web`。

1. **建桌面外壳（Tauri 2 + React + TypeScript）**，在 `apps/desktop` 下：

```bash
cd apps
pnpm create tauri-app desktop --template react-ts --manager pnpm   # 不弹提问的写法；若仍有提问按默认回答
cd desktop && pnpm install
pnpm tauri dev                                                     # 能弹出窗口就算成功
```

2. **装 Tailwind CSS v4（Vite 插件方式）**：

```bash
pnpm add tailwindcss @tailwindcss/vite
```

在 `vite.config.ts` 的 plugins 里加上 `tailwindcss()`；主 CSS 文件只写一行 `@import "tailwindcss";`。v4 不再需要 tailwind.config.js 和 postcss.config.js。

3. **初始化 shadcn/ui**：先在 `tsconfig.json` 和 `tsconfig.app.json` 里加 `@/*` 路径别名，在 `vite.config.ts` 里加同样的 alias，并装 `@types/node`；然后：

```bash
pnpm add -D @types/node
pnpm dlx shadcn@latest init --base radix
# 用户在 ui.shadcn.com/create 挑好风格时，改用：
# pnpm dlx shadcn@latest init --preset <预设代码> --template vite
pnpm dlx shadcn@latest add button card switch table dialog sidebar sonner
```

几个应用共用一套部件时，初始化加 `--monorepo`，部件放在共享包里。

4. **装 Lucide 图标**：

```bash
pnpm add lucide-react
```

5. **给 agent 装技能包**（只装在项目里，不进成品）：

```bash
npx skills@latest add emilkowalski/skills -a claude-code -y
pnpm dlx skills add shadcn/ui -a claude-code -y
```

技能会装到项目的 `.claude/skills/`，跟着仓库一起提交，所有在这个仓库里工作的 agent 都能用。需要 Node.js 22.20 以上；装好后会生成 skills-lock.json，一起提交，换机器时用 npx skills install 恢复。

6. **验收**：`pnpm tauri dev` 打开后，能看到深色主题下、带 Lucide 图标的 shadcn 按钮；`pnpm build` 不报错。
7. **锁版本**：提交 `pnpm-lock.yaml`。以后升级 Tailwind、shadcn/ui、Lucide 单独开任务，升完跑一遍 break-ui。

命令依据：[Tailwind 安装](https://tailwindcss.com/docs/installation)、[shadcn/ui 的 Vite 安装](https://ui.shadcn.com/docs/installation/vite)、[shadcn CLI v4 说明](https://ui.shadcn.com/docs/changelog/2026-03-cli-v4)、[Tauri 建项目](https://github.com/tauri-apps/create-tauri-app)、[Emil 技能包](https://github.com/emilkowalski/skills)、[skills 命令行](https://github.com/vercel-labs/skills)。

## 4 使用规则（给做界面的 agent）

1. **先定主题再拼页面**：先在 Tailwind 主题里定好“深空控制台”的颜色、圆角、字体，再做页面；不直接用 shadcn/ui 的默认主题。
2. **只用一种底座**：Radix。不混用 Base UI 或 React Aria。
3. **图标只用 Lucide**：常用尺寸 16、20、24，线宽保持一致。
4. **动效克制**：状态灯缓慢呼吸、有流量时地图连线流动、页面切换 200 毫秒以内；做完用 review-animations 检查。
5. **兼容性**：最低 Chrome 111、Safari 16.4；Windows 安装包自带 WebView2；低于 iOS 16.4 的设备只保证能用。
6. **安全**：脚本、字体、图标全部打包进程序，不从网上临时加载；Web 入口开严格的内容安全策略（CSP）。
7. **不显差异化**：所有版本同一个名字和图标；没有的功能直接不显示，不出现“受限”“升级”或锁形图标；界面文字里不出现 X/A/B/C/D 这些角色代号。 例外（D-26）：本人在设备详情里能看到权限代码。
8. **自查并记住口味**：每个页面做完跑一遍 break-ui（50 台设备、超长名字、全部红灯、断网）；用户提的修改意见用 learn-taste 记进 `DESIGN.md`。

## 5 参考来源

以下页面都在 2026 年 12 月打开核对过。

| 来源 | 支撑的内容 |
| --- | --- |
| [Tailwind CSS 仓库](https://github.com/tailwindlabs/tailwindcss) | MIT 许可 |
| [Tailwind 安装（Vite）](https://tailwindcss.com/docs/installation) | 当前文档版本 v4.3、安装命令和配置 |
| [Tailwind 浏览器兼容](https://tailwindcss.com/docs/compatibility) | 最低 Chrome 111、Safari 16.4、Firefox 128 |
| [Tailwind v4.1 发布说明](https://tailwindcss.com/blog/tailwindcss-v4-1) | 旧浏览器仍可使用的兜底处理 |
| [shadcn/ui 仓库](https://github.com/shadcn-ui/ui) | MIT 许可、可改造成自己的组件库 |
| [shadcn/ui 的 Vite 安装](https://ui.shadcn.com/docs/installation/vite) | 别名配置、init/add 命令、预设创建页、monorepo |
| [shadcn CLI v4 说明](https://ui.shadcn.com/docs/changelog/2026-03-cli-v4) | --base radix、预设、shadcn 自己的 agent 技能包 |
| [Lucide 仓库](https://github.com/lucide-icons/lucide) | 图标数量、ISC 许可、lucide-react |
| [Emil 技能包](https://github.com/emilkowalski/skills) | 技能清单、安装命令、MIT 许可 |
| [skills 命令行](https://github.com/vercel-labs/skills) | Node.js 版本要求、skills-lock.json、项目安装 |
| [create-tauri-app](https://github.com/tauri-apps/create-tauri-app) | 建项目命令和 react-ts 模板 |
| [EasyTier 图形界面安装说明](https://easytier.cn/en/guide/installation_gui.html) | 旧版 Windows 上 WebView 可能装不上 |
