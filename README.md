# jquick-license

基于 jquick-agent SPI 的运行期授权保护插件。业务代码无需改动，通过字节码增强在启动和方法调用两个时机校验 License 与服务器指纹，用于防止未授权部署、授权到期后继续使用以及离线反编译。

插件以独立 jar 发布，通过 `META-INF/services` 注册到 jquick-agent。内核 API 的调用集中在 `JQuickAgentBridge`，适配不同 agent 版本时只需修改该类。

## 环境要求

- JDK 8（编译目标 1.8）
- Maven 3.5+
- jquick-agent 运行时内核，负责加载插件并提供 ASM 9.6

ASM 依赖在 POM 中声明为 `provided`，由 agent 内核提供，不会打进插件 jar，避免重复类导致的加载冲突。

## 构建

```bash
mvn clean package
```

产物：`target/jquick-license.jar`。

如果内核 API 已作为独立 artifact 发布，激活 profile 并指定版本：

```bash
mvn clean package -Pjquick-agent-api -Djquick.agent.version=<版本>
```

## 配置流程

### 1. 生成密钥对

在签发机执行，生成的私钥必须离线保存：

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickLicenseTool genkeypair --out /secure/keys
```

输出三个文件：

| 文件 | 用途 |
| --- | --- |
| `private.der` | 私钥，仅用于签发，不得随插件或应用发布 |
| `public.der` | 公钥 DER 格式 |
| `public.key` | 公钥 Base64 文本，供插件内置 |

把 `public.key` 的内容覆盖到 `src/main/resources/public.key.example`，并将文件重命名为 `public.key`，然后重新构建。插件启动时会读取该文件验签。

### 2. 采集目标服务器指纹

在目标服务器上以指纹模式启动应用：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=printFingerprint=true \
  -jar /opt/app/app.jar
```

控制台输出各硬件因子和 64 位指纹：

```
=== machine fingerprint (send to license issuer) ===
machineFingerprint=8f3c1a...
  board=...
  cpu=...
  disk=...
  mac=...
  uuid=...
```

采集项包括 CPU、主板、磁盘序列号、MAC 地址和机器 UUID，按因子名排序后做 SHA-256。可用因子少于 `minFactors` 时会拒绝启动，默认至少 2 项。将指纹发给签发方。

### 3. 签发 License

```bash
java -cp target/jquick-license.jar \
  com.gateway.license.JQuickLicenseTool issue \
  --private /secure/keys/private.der \
  --subject "Acme Production" \
  --fingerprint 8f3c1a... \
  --not-before 2026-12-01T00:00:00Z \
  --not-after 2027-12-01T00:00:00Z \
  --grace-hours 72 \
  --modules gateway,proxy \
  --max-concurrency 200 \
  --versions "1.2.*,1.3.*" \
  --out license.lic
```

| 参数 | 说明 |
| --- | --- |
| `--fingerprint` | 目标服务器指纹 |
| `--fingerprint-alts` | 备选指纹，逗号分隔，用于硬件更换或云迁移 |
| `--not-before` / `--not-after` | 生效与到期时间，ISO-8601 UTC |
| `--grace-hours` | 到期后的宽限小时数 |
| `--modules` | 授权模块列表，留空表示不限制 |
| `--max-concurrency` | 受保护方法的最大并发数 |
| `--versions` | 版本白名单，支持 `1.2.*` 形式的通配 |

`license.lic` 是三行 UTF-8 文本：魔数 `JQLIC1`、canonical JSON 的 Base64、RSA 签名的 Base64。验签在字段解析之前完成，任一字节被改动都会导致启动失败。

### 4. 部署并启动

将 `license.lic` 放到目标服务器，通过 `-javaagent` 加载插件：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=license=/etc/jquick/license.lic \
  -jar /opt/app/app.jar
```

启动阶段依次校验签名、时间和指纹。校验结果按 `expirePolicy` 处理。

## 运行参数

参数写在 `-javaagent:jar=...` 之后，逗号分隔。也可用 `-Djquick.protect.<参数名>=<值>` 注入，系统属性优先级更高，便于容器环境覆盖。

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `license` | `./license.lic` | License 文件路径 |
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
| `logFile` | `~/.jquick-hub/protect.log` | 日志文件路径 |

`protectedPackages` 决定哪些类会被织入校验钩子，例如：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,protectedPackages=com.acme.biz,com.acme.core \
  -jar /opt/app/app.jar
```

## 过期策略

| 策略 | 行为 |
| --- | --- |
| `DENY` | 拒绝启动或拒绝调用，抛出受控异常，业务不继续执行 |
| `ALERT` | 记录告警日志，业务继续运行 |
| `DEGRADE` | 进入受限模式，业务继续运行但功能受限 |

强管控环境：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,expirePolicy=DENY,ntp=true \
  -jar /opt/app/app.jar
```

平滑过渡环境：

```bash
java -javaagent:/opt/jquick/jquick-license.jar=\
license=/etc/jquick/license.lic,expirePolicy=ALERT,graceHours=168 \
  -jar /opt/app/app.jar
```

启用 NTP 后，本地时间与 NTP 偏差超过 `clockMaxSkewMs` 时改用 NTP 时间，并记录告警。运行期会检测时钟回拨。授权起始时间、到期时间和宽限期均按可信时间计算。

## attach 动态挂载

被挂载的是 jquick-agent 内核 jar，其 Manifest 中含 `Agent-Class`；本插件通过 SPI 被内核发现，自身不含 `agentmain` 入口。模块提供 `JQuickAttachMain` 作为便捷入口，用反射调用 Attach API，无需在编译期绑定 JDK8 的 `tools.jar` 或 JDK9+ 的 `jdk.attach` 模块。

```bash
java -cp /opt/jquick/jquick-agent.jar:/opt/jquick/jquick-license.jar \
  com.gateway.license.JQuickAttachMain \
  /opt/jquick/jquick-agent.jar <pid> \
  license=/etc/jquick/license.lic,expirePolicy=ALERT
```

JDK8 运行时需把 `%JAVA_HOME%/lib/tools.jar` 加入 classpath，JDK9+ 默认可用 `jdk.attach`。生产环境优先使用 `-javaagent`：容器中的 attach 需要同 pid namespace、`/proc` 可见，且 JDK9+ 默认对 attach 有限制。

## 日志

日志默认写入 `~/.jquick-hub/protect.log`，同时输出到 stdout。签名失败、指纹不匹配、时钟回拨、过期与策略切换都会记录。可用 `logFile` 参数修改路径。日志写入失败会被忽略，不影响授权校验。

## 注意事项

- 运行期增强只修改方法体，不增删字段或方法，符合 JVM retransform 的限制。
- 校验失败通过受控异常中止业务，不会调用 `System.exit` 或直接终止 JVM。
- 插件包内只有 RSA 公钥，私钥仅存在于签发机。公钥可被读取是设计的一部分，不影响安全性。
- 云主机迁移、网卡增减或磁盘更换会改变指纹。迁移前可通过 `--fingerprint-alts` 预置备选指纹。
- 授权校验保护的是部署与运行时环境，不能阻止 JVMTI 或 heap dump 读取已加载到内存中的字节码。

## License

Apache License 2.0
