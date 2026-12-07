# Home Room — 设计草案

场景：iPad Pro (M4) 在学校机房 Wi-Fi 7 下，经 Tailscale 直连宿舍 Mac（MacBook Pro M2 Max，1 Gbps 对称、公网 IPv4、UDP 不受限）。不考虑任何中转。

## 已定决策

- **全 Rust + WaterUI**：界面用 WaterUI；ScreenCaptureKit / VideoToolbox 走 waterkit 已有绑定（`waterkit-screen`、`waterkit` codec），缺的 Apple 框架绑定补进 waterkit，不在 Home Room 内另写。
- **Passkey RP ID**：`homeroom.lightzen.dev`，托管 `/.well-known/apple-app-site-association`。
- **Tailscale**：依赖两端系统 Tailscale App；iPad 首次输入 Mac 的 MagicDNS 名并记住。

## 1. 总体结构

```
iPad (client)                                    Mac (host)
┌──────────────────────────┐   tailnet (WireGuard 直连)   ┌──────────────────────────────┐
│ WaterUI 界面               │◀────── QUIC (quinn) ──────▶│ WaterUI 菜单栏界面              │
│  VTDecompression → Metal  │  datagram: 视频切片 + FEC     │  CGVirtualDisplay（匹配客户端）  │
│  EDR (PQ) 立即上屏         │  stream:   控制/输入/剪贴板/文件 │  ScreenCaptureKit 10-bit 采集   │
│  UITouch/Pencil/键盘/指针  │                               │  VTCompression HEVC Main10      │
│  ASAuthorization (Passkey)│                               │  CGEvent 注入 / 触控注入         │
└──────────────────────────┘                               └──────────────────────────────┘
         └──────────────── Rust：WaterUI 界面 + waterkit 平台绑定 + 平台无关 core────────────────┘
```

- 全部 Rust：协议、QUIC 传输、FEC/NACK、基于时延梯度的码率控制、Passkey 断言校验是平台无关的 crate；Apple 框架调用（采集、编解码、上屏、输入、剪贴板、ASAuthorization）经 waterkit，界面经 WaterUI。
- **光标本地渲染**：host 单独发送光标图像与位置，client 在 Metal 层叠加，指针手感不受视频延迟影响。

## 2. 视频管线

| 环节 | 方案 |
|---|---|
| 虚拟屏 | `CGVirtualDisplay`（私有 API），按客户端像素尺寸、缩放、刷新率创建；iPad Pro 13" = 2752×2064 HiDPI，ProMotion 可开 120 Hz |
| 采集 | `SCStream`，10-bit 420 像素格式，`captureDynamicRange` 取 HDR 档位 |
| 编码 | `VTCompressionSession` HEVC Main10；`EnableLowLatencyRateControl` + `RealTime` + `PrioritizeEncodingSpeedOverQuality`，无 B 帧、无限 GOP，丢包时强制 IDR 或用 LTR 恢复 |
| 码率 | 4K60 10-bit 桌面内容约 80–150 Mbps，上限按链路探测动态调整；1 Gbps 和 Wi-Fi 7 都有充足余量 |
| 传输 | QUIC datagram（RFC 9221），每帧切片 + Reed-Solomon FEC，未恢复的帧 NACK 重传或请求关键帧 |
| 解码/上屏 | `VTDecompressionSession` → `CAMetalLayer`（`wantsExtendedDynamicRangeContent`，PQ 色彩空间），收到即呈现 |

## 3. 网络与安全

- **Tailscale**：媒体流走 WireGuard 直连；Tailscale 控制面只负责协调，不经手数据。
- **服务端身份**：tailnet IP 已由 WireGuard 节点密钥认证，所以 client 连接 `100.x`/MagicDNS 时就确认了 host 身份。
- **客户端认证 = Passkey，没有密码**：
  - 需要一个域名托管 `apple-app-site-association`（`webcredentials`），作为 RP ID。这是个静态文件，由 Apple CDN 缓存，运行时不依赖它。
  - 注册在 Mac 本机完成：host 调用 `ASAuthorizationPlatformPublicKeyCredentialProvider` 创建 Passkey，保存凭据 ID 和公钥；iCloud 钥匙串同步到 iPad。不需要配对码。
  - 每次连接：challenge = QUIC TLS exporter（通道绑定）+ host nonce，iPad 用 Face ID 签名，Rust core 验签。中间人拿到的断言绑定的是它自己的会话，没法转发。
- **分发**：host 用到私有 API、辅助功能权限和触控注入，只能走 Developer ID（非 Mac App Store）。iPad client 全部是公开 API。

## 4. 输入

- 键盘：`UIPress`/`GCKeyboard` → HID usage → `CGEventPost`。
- 指针/触控板：`UIPointerInteraction` + `GCMouse`（锁定指针时取相对位移），滚动带 phase 和像素级精度，捏合/旋转合成手势事件。
- Apple Pencil：压力/倾角 → CGEvent tablet 事件（公开 API），手写板应用可直接用。
- **触控（macOS 27）**：见风险 R2。

## 5. 剪贴板与拖拽

- 剪贴板：双向同步，按 UTI 分类型；大内容走 stream 懒加载。macOS 15.4 起有 `NSPasteboard.accessBehavior`，host 需要用户设为“始终允许”；iPadOS 读其他 App 内容需要“允许粘贴”。
- iPad → Mac 拖拽：远程视图上的 `UIDropInteraction` 接收文件并传输，host 在光标处用自己的透明窗口发起 `NSDraggingSession`。macOS 27 新增 `beginDraggingSession(items:gesture:source:)`，可以由手势驱动。
- Mac → iPad 拖拽：通过 drag pasteboard 检测 Mac 侧正在进行的拖拽；手指拖出远程视图边缘时，在 iPad 侧接成 `UIDragInteraction`。难度最高，放在最后。

## 6. 已核实的风险

- **R1 HDR 与虚拟屏冲突**：BetterDisplay 的说明称 `CGVirtualDisplay` 不支持 HDR，虚拟屏上 EDR headroom 为 1.0，应用会按 SDR 渲染。macOS 27 是否有变化还没验证。如果仍不支持，需求 1（HDR）和需求 4（自适应虚拟屏）不能在同一会话里同时满足。
- **R2 macOS 27 触控只对 Sidecar 开放**：macOS 27 的触控输入只通过 Sidecar 到达，应用侧经手势识别器接收。我查了 SDK：新增的 `NSScreen.touchCapabilities`、`NSPanGestureRecognizer.minimumNumberOfTouches`、`NSScrollView.touchScrollingEnabled` 都是接收端 API，CGEvent 和 IOKit HID 里没有任何注入接口。可以尝试的路径：
  - (a) 用 CoreHID `HIDVirtualDevice`（公开 API，需要 `com.apple.developer.hid.virtual.device` entitlement）创建多点触控 digitizer，看 macOS 27 是否把它关联到某块屏幕（观察 `touchCapabilities` 是否变化）。历史上 macOS 会忽略 HID 触摸屏。
  - (b) 逆向 Sidecar 的触控投递路径（SidecarCore / SkyLight 私有接口）。
- **R3 HEVC 低延迟码控**：SDK 头文件没有限定编码格式，但这个模式最早只支持 H.264。需要在宿舍 Mac 的芯片上用 `VTCopySupportedPropertyDictionaryForEncoder` 实测 HEVC Main10 能否开启。
- **R4 锁屏/登录窗口**：Mac 锁屏后的采集和输入需要特权组件（LaunchDaemon + 登录窗口会话代理），首个里程碑不包含。

## 7. 里程碑

1. **Spike**：R1 / R2 / R3 实测，得出结论再定方案。
2. **视频端到端**：虚拟屏 → HEVC → QUIC → iPad Metal 上屏，加上键盘鼠标。目标是测出端到端延迟基线。
3. Passkey 认证。
4. 剪贴板。
5. 触控 + Pencil。
6. 拖拽。
7. HDR（取决于 R1 的结论）。
8. 锁屏支持。

## 来源

- [Sidecar Gains Direct Touch Support in macOS 27 — Appleosophy](https://appleosophy.com/2026/06/09/sidecar-gains-direct-touch-support-in-macos-27/)
- [AppKit in macOS 27 — Michael Tsai](https://mjtsai.com/blog/2026/06/18/appkit-in-macos-27/)
- [macOS Touch — Michael Tsai](https://mjtsai.com/blog/2026/06/18/macos-touch/)
- [Hands on: Sidecar touch in macOS 27 — AppleInsider](https://appleinsider.com/articles/26/06/10/hands-on-sidecar-previews-a-full-touch-interface-for-macos-27)
- [BetterDisplay（虚拟屏 HDR 限制）](https://github.com/waydabber/betterdisplay)
- [FFmpeg videotoolboxenc 低延迟补丁讨论](https://ffmpeg.org/pipermail/ffmpeg-devel/2023-May/309859.html)
- 本机 MacOSX27.0.sdk 头文件：`NSScreen.h`、`NSEvent.h`、`NSView.h`、`VTCompressionProperties.h`、`NSPasteboard.h`、CoreHID swiftinterface
