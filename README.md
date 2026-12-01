# jquick-license

运行期授权保护组件，同时提供两种接入方式：

- **独立 javaagent**：jar 自带 `Premain-Class` / `Agent-Class`，完成 License 验签、服务器指纹校验、时钟校验、class 字节码解密与方法级校验。
- **jquick-agent SPI 插件**：通过 `META-INF/services` 注册，由 jquick-agent 内核加载。内核 API 调用集中在 `JQuickAgentBridge`，适配不同内核版本时只改该类。

业务代码无需改动。发布出去的 class 是密文，必须配合匹配的 License 与机器绑定才能解密执行；绑定既可以在签发时写死，也可以在首次运行时自动完成。

## 环境要求

- JDK 8（编译目标 1.8）
- Maven 3.5+
- ASM 9.6 已打包进 jar 并 relocate 到 `com.gateway.license.shaded.asm`，独立使用时不需要外部依赖

## 构建

```bash
mvn clean package
```

产物：`target/jquick-license.jar`（约 310KB，含 ASM 与 Manifest 入口）。

如果同时接入 jquick-agent 内核 API，激活 profile 并指定版本：

```bash
mvn clean package -Pjquick-agent-api -Djquick.agent.version=<版本>
```

## 配置流程

### 1. 生成密钥对

在签发机执行，私钥必须离线保存：

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickLicenseTool genkeypair --out /secure/keys
```

| 文件 | 用途 |
| --- | --- |
| `private.der` | 私钥，仅用于签发，不得随插件或应用发布 |
| `public.der` | 公钥 DER 格式 |
| `public.key` | 公钥 Base64 文本 |

公钥有两种投放方式：

- 覆盖 `src/main/resources/public.key.example` 并改名为 `public.key`，重新构建，jar 内置公钥；
- 运行时通过 `publicKey=<路径>` 参数指定（推荐，换密钥不必重新打 jar）。

### 2. 采集目标服务器指纹

在目标服务器上执行：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=printFingerprint=true \
  -cp /opt/jquick/jquick-license.jar \
  com.gateway.license.JQuickLicenseTool --help
```

输出：

```
=== machine fingerprint (send to license issuer) ===
machineFingerprint=8f3c1a...
  board=...
  cpu=...
  disk=...
  mac=...
  uuid=...
```

采集 CPU、主板、磁盘序列号、MAC 和机器 UUID，排序后做 SHA-256。指纹打印模式不检查最少因子数；正式启动时可用因子少于 `minFactors` 会拒绝运行。将指纹发给签发方。

### 3. 签发 License

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickLicenseTool issue \
  --private /secure/keys/private.der \
  --subject "jquick-hub Production" \
  --fingerprint 8f3c1a... \
  --not-before 2026-12-01T00:00:00Z \
  --not-after 2027-12-01T00:00:00Z \
  --grace-hours 72 \
  --modules gateway,proxy \
  --max-concurrency 200 \
  --versions "1.2.*" \
  --out license.lic
```

| 参数 | 说明 |
| --- | --- |
| `--fingerprint` | 目标机器指纹；传 `*` 表示待激活，首次运行时绑定 |
| `--fingerprint-alts` | 备选指纹，逗号分隔，用于硬件更换或云迁移 |
| `--not-before` / `--not-after` | 生效与到期时间，ISO-8601 UTC |
| `--grace-hours` | 到期后的宽限小时数 |
| `--modules` | 授权模块列表，留空表示不限制 |
| `--max-concurrency` | 受保护方法的最大并发数 |
| `--versions` | 版本白名单，支持 `1.2.*` 形式的通配 |

`license.lic` 是三行 UTF-8 文本：魔数 `JQLIC1`、canonical JSON 的 Base64、RSA 签名的 Base64。验签先于字段解析，任一字节被改动都会导致启动失败。

### 4. 部署并启动

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,publicKey=/etc/jquick/public.key,minFactors=2 \
  -jar /opt/app/app.jar
```

启动阶段依次校验签名、时间、指纹，成功后再注册 class 解密器和运行期闸门。

## 加密 class 字节码

### 原理

`JQuickClassEncryptTool` 在构建期把指定包的 `.class` 替换为 AES-256-GCM 密文：

```
JQCLS002(8) + nonce(16) + iv(12) + ciphertext + tag(16)
```

V2 密钥由 `SHA256(License 签名 | 文件头 nonce)` 派生，构建期不需要目标机器指纹。机器绑定推迟到首次运行：License 中 `machineFingerprint=*` 表示待激活，Agent 首次启动采集指纹写入激活文件，后续启动复用并校验。

旧格式 `JQCLS001` 密钥为 `SHA256(License 签名 | 机器指纹 | nonce)`，保留兼容已加密的发布包；不传 `--fingerprint` 即生成 V2 密文。

Agent 启动验签通过后，在 `defineClass` 之前解密，明文只存在于 JVM 内存。

- 没有 License：验签失败，启动被拒绝；
- 复制到另一台机器：激活文件中的指纹与当前机器不符，启动被拒绝；
- 改 License 字段：签名失效；
- 篡改激活文件：HMAC 校验失败；
- 直接反编译发布包：只能看到密文，jd-gui / CFR 无法解析。

每个 class 使用独立随机 IV。私钥不进入 agent 包，签发工具读取的只是 License 里可公开的签名值。

### 加密 jquick-hub-server

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickClassEncryptTool jar \
  --in ../jquick-hub/jquick-hub-server/target/jquick-hub-server-1.2.0-shaded.jar \
  --out /opt/jquick/jquick-hub-server-enc.jar \
  --license /etc/jquick/license.lic \
  --include com.gateway
```

不传 `--fingerprint` 即使用 V2 密文，构建机无需知道目标机器。若需要旧格式的指纹绑定，可显式加 `--fingerprint 8f3c1a...`。

`--include` 指定要加密的包前缀，逗号分隔多个；`--exclude` 可排除子包。加密后的 jar 结构不变，可直接替换原 fat jar。

启动：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,publicKey=/etc/jquick/public.key,minFactors=2,protectedPackages=com.gateway \
  -jar /opt/jquick/jquick-hub-server-enc.jar
```

Docker 场景把 agent jar、License 和公钥一起 COPY 进镜像，并在 ENTRYPOINT 中加 `-javaagent` 参数，或在启动时设置 `JAVA_TOOL_OPTIONS`。

### 加密 jquick-hub-gui

先执行 `build-exe.bat` 生成 bundle，再用 `JQuickGuiEncryptTool` 处理后重新压 SFX：

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickGuiEncryptTool \
  --bundle ../jquick-hub/jquick-hub-gui/dist/bundles/jquick-hub-gui \
  --license /etc/jquick/license.lic \
  --publicKey /etc/jquick/public.key \
  --agentJar target/jquick-license.jar \
  --agentPath "C:/jquick/jquick-license.jar" \
  --packages com.gateway \
  --minFactors 2 \
  --activationFile "C:/ProgramData/jquick/activation.dat"
```

`--fingerprint` 可省略，省略后首次运行绑定目标机器；`--activationFile` 指定绑定文件位置，必须是客户机可写目录。

工具会：

1. 备份 `app/jquick-hub-gui.jar` 为 `.plain`；
2. 加密原 jar；
3. 把 agent jar 复制进 bundle 根目录；
4. 在 `app/jquick-hub-gui.cfg` 的 `[JVMOptions]` 写入 `-javaagent` 与包配置。

`javapackager` 的 `JVMOptions` 不展开 `$APPDIR`，所以 `--agentPath` 必须写目标机上的绝对路径，并把 agent jar、License、公钥放到该路径对应的位置。另一种做法是由 `install.bat` 设置 `JAVA_TOOL_OPTIONS`，JVM 会自动读取其中的 `-javaagent` 参数，避免写死路径。

处理完 bundle 后，按 `build-exe.bat` 的第 3、4 步重新用 7-Zip 压成单文件 exe 即可分发。

### 制作 Docker 加密镜像

`jquick-hub-server/Dockerfile.encrypted` 分三阶段：Maven 构建 fat jar → `jquick-license` 加密 → 运行镜像只保留加密 jar、agent 和公钥。构建期不需要指纹，License 不进入镜像，运行时挂载，机器绑定在首次启动时完成。

**1. 签发待激活 License**

把 `--fingerprint` 设为 `*`，表示机器绑定推迟到首次运行：

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickLicenseTool issue \
  --private /secure/keys/private.der \
  --subject jquick-hub-enc --fingerprint PENDING_ACTIVATION \
  --not-after 2027-12-01T00:00:00Z \
  --out license.lic
```

也可传 `--fingerprint '*'`，但在 shell 中需要加引号，避免被展开成当前目录文件名。构建阶段和运行时必须使用同一个 `license.lic`（签名必须一致），否则 V2 密文无法解密。

**2. 构建镜像**

```bat
cd /d D:\idea\jquick-hub\jquick-hub-server
build-encrypted-image.bat C:\secure\license.lic C:\secure\public.key jquick-hub:1.2.0-enc
```

ARM64：

```bat
build-encrypted-image.bat C:\secure\license.lic C:\secure\public.key jquick-hub:1.2.0-arm64-enc linux/arm64
```

旧版第三个参数为指纹的调用方式仍然可用，该参数会被忽略。脚本把 agent jar、License、公钥临时放进 `jquick-hub-server/.license-build/`，构建结束后删除；该目录已加入 `.gitignore`。agent jar 默认取 `../../jquick-license/target/jquick-license.jar`，可用环境变量 `JQUICK_LICENSE_JAR` 覆盖。构建需要 Docker daemon 正在运行。

**3. 首次启动绑定 MAC**

镜像 ENTRYPOINT 已配置 `fingerprintSource=mac,activationFile=/etc/jquick/activation.dat`。容器第一次启动时采集 MAC，写入激活文件；之后启动读取该文件并比对指纹，不一致则按 `DENY` 策略拒绝启动。

激活文件必须挂载到持久化卷，否则容器重建后会重新绑定，失去防复制意义：

```bash
docker run -d --name jquick-hub-enc \
  -p 18080:18080 \
  -v jquick-activation:/etc/jquick \
  -v C:/secure/license.lic:/etc/jquick/license.lic:ro \
  -e JQUICK_LISTEN_PORT=18080 \
  jquick-hub:1.2.0-enc
```

未挂载 License 会因验签失败拒绝启动；换机器或改 MAC 会因激活指纹不匹配而中止。要让容器 MAC 固定，可使用固定 bridge 网络并指定 `--mac-address`；`network_mode: host` 时绑定的是宿主机 MAC。其他 jquick-hub 环境变量和 yaml 挂载方式与原镜像一致。

**4. 重新绑定**

机器硬件更换或容器 MAC 变化后，删除激活卷中的 `activation.dat` 即可重新绑定：

```bash
docker run --rm -v jquick-activation:/etc/jquick alpine rm -f /etc/jquick/activation.dat
```

重新绑定意味着原激活记录作废，生产环境应由运维确认后执行。

### 验证

```bash
# 不带 agent：应报 ClassFormatError
java -jar app-enc.jar

# 带 agent：业务正常启动
java -javaagent:target/jquick-license.jar=license=license.lic,publicKey=keys/public.key,minFactors=1 -jar app-enc.jar
```

指纹不匹配或 License 被篡改时，启动阶段直接拒绝，不会进入业务代码。

## 运行参数

参数写在 `-javaagent:jar=...` 之后，逗号分隔。也可用 `-Djquick.protect.<参数名>=<值>` 注入，系统属性优先级更高。

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `license` | `./license.lic` | License 文件路径 |
| `publicKey` | 空 | 公钥文件路径；jar 内置公钥为空时必填 |
| `expirePolicy` | `DENY` | 过期策略：`DENY` / `ALERT` / `DEGRADE` |
| `graceHours` | 沿用 License | 覆盖宽限期，与 License 中的值取较小者 |
| `ntp` | `false` | 是否启用 NTP 校时 |
| `ntpServers` | `pool.ntp.org,time.aliyun.com` | NTP 服务器列表，逗号分隔 |
| `clockMaxSkewMs` | `300000` | 本地时间与 NTP 偏差阈值，超过则改用 NTP 时间 |
| `minFactors` | `2` | 指纹采集所需的最少可用因子数 |
| `protectedPackages` | 空 | 需要增强的包前缀，逗号分隔 |
| `checkIntervalSeconds` | `60` | 运行期完整校验的时间间隔 |
| `maxConcurrency` | 沿用 License | 覆盖最大并发数，与 License 中的值取较小者 |
| `printFingerprint` | `false` | 只输出指纹，不启用授权校验 |
| `activationFile` | `./activation.dat` | 首次运行绑定结果，需放在可写且持久化的位置 |
| `fingerprintSource` | `full` | `full` 采集全部因子，`mac` 只按 MAC 绑定 |
| `logFile` | `~/.jquick-hub/protect.log` | 日志文件路径 |

`protectedPackages` 决定哪些类被织入校验钩子。组件自身的 `com.gateway.license` 包会被自动排除，避免递归增强。

## 过期策略

| 策略 | 行为 |
| --- | --- |
| `DENY` | 拒绝启动或拒绝调用，抛出受控异常，业务不继续执行 |
| `ALERT` | 记录告警日志，业务继续运行 |
| `DEGRADE` | 进入受限模式，业务继续运行但功能受限 |

加密场景下只有 `DENY` 能形成完整保护：密文必须在验签和指纹校验通过后才能解密，其他策略下加密类仍无法加载。

强管控环境：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,publicKey=/etc/jquick/public.key,expirePolicy=DENY,ntp=true \
  -jar /opt/jquick/jquick-hub-server-enc.jar
```

平滑过渡环境：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,expirePolicy=ALERT,graceHours=168 \
  -jar /opt/app/app.jar
```

启用 NTP 后，本地时间与 NTP 偏差超过 `clockMaxSkewMs` 时改用 NTP 时间，并记录告警。运行期会检测时钟回拨。

## attach 动态挂载

`jquick-license.jar` 的 Manifest 中含 `Agent-Class`，可直接挂载：

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickAttachMain \
  target/jquick-license.jar <pid> \
  license=/etc/jquick/license.lic,publicKey=/etc/jquick/public.key
```

`JQuickAttachMain` 用反射调用 Attach API，无需在编译期绑定 JDK8 的 `tools.jar` 或 JDK9+ 的 `jdk.attach` 模块。

已经加载的类不会因 attach 自动解密。加密类必须在 JVM 启动前通过 `-javaagent` 挂载；attach 只适用于未加密类或后续新加载的类。容器中的 attach 需要同 pid namespace、`/proc` 可见，生产环境优先使用 `-javaagent`。

## 日志

日志默认写入 `~/.jquick-hub/protect.log`，同时输出到 stdout。签名失败、指纹不匹配、时钟回拨、过期与策略切换都会记录。可用 `logFile` 参数修改路径。日志写入失败会被忽略，不影响授权校验。

## 注意事项

- 运行期增强只修改方法体，不增删字段或方法，符合 JVM retransform 的限制。
- 校验失败通过受控异常中止业务，不会调用 `System.exit` 或直接终止 JVM。
- 插件包内只有 RSA 公钥，私钥仅存在于签发机。
- 云主机迁移、网卡增减或磁盘更换会改变指纹。迁移前可通过 `--fingerprint-alts` 预置备选指纹。
- 对 jar 签名后再加密会破坏原签名，需去掉 `META-INF/*.SF`、`*.RSA` 后重新签名。
- 加密切断的是静态反编译路径，不能阻止 JVMTI、heap dump 或调试器读取内存中的明文字节码。

## License

Apache License 2.0
