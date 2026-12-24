import {
  alerts,
  assets,
  findAlert,
  getEventsForAlert,
  processTrees,
  threatIntel,
  users
} from "./data.mjs";

const severityBase = {
  critical: 58,
  high: 44,
  medium: 30,
  low: 16
};

const signalWeights = {
  malicious_ioc: 28,
  suspicious_process_chain: 16,
  persistence: 10,
  sensitive_asset: 8,
  successful_legacy_auth: 14,
  many_failures: 8,
  corporate_vpn: -22,
  mfa_success: -4,
  approved_automation: -18,
  signed_process: -4,
  trusted_destination: -8
};

const toolLabels = {
  search_events: "检索关联日志",
  get_process_tree: "还原进程树",
  lookup_observables: "查询威胁情报",
  get_asset_context: "读取资产上下文",
  get_user_context: "读取账号上下文",
  find_related_alerts: "寻找相关告警"
};

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function collectSignals(alert, alertEvents, intelResults, asset, user) {
  const signals = [];

  for (const signal of asset?.signals ?? []) signals.push(signal);
  for (const event of alertEvents) {
    for (const signal of event.details?.signals ?? []) signals.push(signal);
  }
  if (intelResults.some((item) => item.reputation === "malicious")) {
    signals.push("malicious_ioc");
  }
  if (user?.privileged) signals.push("sensitive_asset");

  return unique(signals);
}

function extractObservables(alert, alertEvents) {
  const values = [];
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(alert.entity.ip ?? "")) {
    values.push(alert.entity.ip);
  }

  for (const event of alertEvents) {
    if (event.details?.domain) values.push(event.details.domain);
    if (event.details?.destinationIp) values.push(event.details.destinationIp);
    if (event.details?.destination) values.push(event.details.destination);
    if (event.details?.vpn) values.push(event.details.vpn);
    if (event.raw) {
      const ipMatches = event.raw.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [];
      values.push(...ipMatches);
      const domains = event.raw.match(/\b[a-z0-9.-]+\.(?:top|example|com|net|org)\b/gi) ?? [];
      values.push(...domains);
    }
  }

  return unique(values);
}

const signalLabels = {
  malicious_ioc: "命中恶意威胁情报",
  suspicious_process_chain: "可疑进程执行链",
  persistence: "持久化行为",
  sensitive_asset: "敏感资产或特权账号",
  successful_legacy_auth: "旧协议认证成功",
  many_failures: "高频认证失败",
  corporate_vpn: "企业 VPN 出口",
  mfa_success: "MFA 成功",
  approved_automation: "批准的自动化流程",
  signed_process: "签名进程",
  trusted_destination: "可信目标"
};

function explainRisk(alert, signals) {
  const baseScore = severityBase[alert.severity] ?? 20;
  const factors = [
    {
      signal: "severity_base",
      label: "告警严重度基础分",
      weight: baseScore
    }
  ];

  for (const signal of signals) {
    const weight = signalWeights[signal] ?? 0;
    if (weight === 0) continue;

    factors.push({
      signal,
      label: signalLabels[signal] ?? signal,
      weight
    });
  }

  const rawScore = factors.reduce(
    (total, factor) => total + factor.weight,
    0
  );

  return {
    baseScore,
    rawScore,
    cappedScore: Math.max(1, Math.min(99, rawScore)),
    factors
  };
}

function riskScore(alert, signals) {
  return explainRisk(alert, signals).cappedScore;
}

function decideVerdict(signals) {
  const maliciousIoc = signals.includes("malicious_ioc");
  const suspiciousExecution =
    signals.includes("suspicious_process_chain") || signals.includes("persistence");
  const credentialTakeover =
    signals.includes("successful_legacy_auth") && signals.includes("many_failures");

  if (maliciousIoc && (suspiciousExecution || credentialTakeover)) return "malicious";
  if (
    signals.includes("approved_automation") &&
    signals.includes("signed_process") &&
    signals.includes("trusted_destination")
  ) {
    return "benign";
  }
  if (
    signals.includes("corporate_vpn") &&
    signals.includes("mfa_success") &&
    !maliciousIoc
  ) {
    return "benign";
  }
  return "suspicious";
}

function riskLevel(score, verdict) {
  if (verdict === "benign") return "low";
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 35) return "medium";
  return "low";
}

function confidenceFor(verdict, score) {
  if (verdict === "malicious") return score >= 85 ? 0.97 : 0.9;
  if (verdict === "benign") return score <= 20 ? 0.94 : 0.86;
  return 0.72;
}

function techniqueMap(alert, signals) {
  const techniques = [];
  if (alert.source.includes("Mail")) techniques.push({ id: "T1566", name: "钓鱼" });
  if (alert.kind === "endpoint") {
    techniques.push(
      { id: "T1204.002", name: "恶意文件执行" },
      { id: "T1059.001", name: "PowerShell" },
      { id: "T1105", name: "入口工具传输" }
    );
  }
  if (signals.includes("persistence")) {
    techniques.push({ id: "T1547.001", name: "注册表自启动" });
  }
  if (signals.includes("many_failures")) {
    techniques.push({ id: "T1110.003", name: "密码喷洒" });
  }
  if (signals.includes("successful_legacy_auth")) {
    techniques.push({ id: "T1078", name: "有效账户滥用" });
  }
  return unique(techniques.map((technique) => `${technique.id}|${technique.name}`)).map(
    (item) => {
      const [id, name] = item.split("|");
      return { id, name };
    }
  );
}

function attackPath(alert) {
  if (alert.id === "ALT-2026-1042") {
    return [
      "用户收到带宏的 DOCM 发票附件并打开",
      "WINWORD.EXE 启动隐藏 PowerShell 进程",
      "终端访问新注册域名并下载脚本",
      "脚本创建注册表自启动项，并使用 certutil 二次下载"
    ];
  }
  if (alert.id === "ALT-2026-1031") {
    return [
      "外部来源对管理员账号进行连续密码尝试",
      "攻击者使用旧版 NTLM 协议完成认证",
      "登录后枚举高权限组成员"
    ];
  }
  if (alert.id === "ALT-2026-1039") {
    return [
      "员工切换公司 VPN 出口",
      "身份系统基于地理位置误判为不可能旅行",
      "上下文核验确认 MFA、受管设备和日常资源访问"
    ];
  }
  return [
    "公司备份代理发起计划内上传",
    "DLP 扫描确认为公开测试构建产物",
    "备份目标位于企业批准白名单"
  ];
}

function summaryFor(alert, verdict, signals) {
  if (alert.id === "ALT-2026-1042" && verdict === "malicious") {
    return "高度确信为恶意活动。带宏文档触发 PowerShell 下载链，连接的基础设施被确认关联 C2，并在终端建立自启动持久化。证据同时表明终端承载财务敏感资料，应立即进入主机隔离和凭据轮换流程。";
  }
  if (alert.id === "ALT-2026-1031" && verdict === "malicious") {
    return "高度怀疑管理员账号已被接管。连续密码尝试后出现一次无 MFA 的旧协议成功登录，且登录后立刻枚举高权限组。虽然尚未观察到目录修改，但当前权限足以造成重大影响，应按凭据泄露事件处置。";
  }
  if (verdict === "benign" && signals.includes("corporate_vpn")) {
    return "判定为规则误报。两次登录均来自受管企业 VPN，设备指纹一致且 MFA 成功，访问范围符合日常基线。地理距离差异来自不同 VPN 出口，不代表真实位置在 38 分钟内发生变化。";
  }
  if (verdict === "benign" && signals.includes("approved_automation")) {
    return "判定为非恶意流量。上传进程为签名备份代理，目标在企业白名单，DLP 未发现敏感内容，传输量与计划内测试构建备份任务一致。建议关闭告警并调整账号级数据量基线。";
  }
  return "当前证据不足以形成高置信结论，建议由值班分析师继续检查终端内存、身份审计记录和同源网络活动。";
}

function impactFor(alert, verdict) {
  if (verdict === "benign") {
    return "未发现实际安全影响。当前风险来自规则对正常业务流程的覆盖不足。";
  }
  if (alert.id === "ALT-2026-1042") {
    return "攻击者可能已在财务终端建立持久化，并具备窃取预算、付款审批资料或横向移动到共享文件服务器的能力。";
  }
  if (alert.id === "ALT-2026-1031") {
    return "域管理身份一旦被控制，攻击者可修改权限、创建持久账号或部署全域策略，影响范围覆盖整个身份域。";
  }
  return "仍需补充证据以确定影响范围。";
}

function actionsFor(alert, verdict) {
  if (verdict === "benign") {
    return [
      {
        priority: "P3",
        title: "关闭告警并记录误报原因",
        detail: "将当前上下文字段加入调查备注，便于后续审计。",
        mode: "analyst_check"
      },
      {
        priority: "P4",
        title: "优化检测规则",
        detail:
          alert.id === "ALT-2026-1039"
            ? "对进入企业 VPN 地址池的登录结果增加地理位置抑制条件。"
            : "为批准备份账号设置独立的日传输量基线。",
        mode: "rule_change"
      }
    ];
  }

  if (alert.id === "ALT-2026-1042") {
    return [
      {
        priority: "P0",
        title: "隔离终端 FIN-WS-023",
        detail: "保留网络取证通道，隔离前确认业务负责人已被通知。",
        mode: "human_approval"
      },
      {
        priority: "P0",
        title: "重置 lin.chen 凭据并撤销会话",
        detail: "同时检查同账号在其他终端的登录与文件访问。",
        mode: "human_approval"
      },
      {
        priority: "P1",
        title: "全租户检索 IOC",
        detail: "搜索 192.0.2.42、cdn-metrics.example 和脚本哈希的历史通信。",
        mode: "read_only_query"
      },
      {
        priority: "P1",
        title: "采集主机取证包",
        detail: "保留自启动项、临时脚本、进程内存与相关浏览器/邮件记录。",
        mode: "human_approval"
      }
    ];
  }

  return [
    {
      priority: "P0",
      title: "禁用 admin.svc 并撤销当前会话",
      detail: "服务账号涉及生产身份管理，执行前由值班负责人双人复核。",
      mode: "human_approval"
    },
    {
      priority: "P0",
      title: "轮换管理员凭据与依赖密钥",
      detail: "排查使用该账号的脚本、计划任务和配置管理系统。",
      mode: "human_approval"
    },
    {
      priority: "P1",
      title: "审计高权限组与目录变更",
      detail: "重点检查新账号、组成员变化、委派权限和全域策略。",
      mode: "read_only_query"
    },
    {
      priority: "P1",
      title: "封禁来源 198.51.100.77",
      detail: "先确认没有业务依赖，再同步到边界防火墙与身份系统。",
      mode: "human_approval"
    }
  ];
}

function openQuestionsFor(alert, verdict) {
  if (verdict === "benign") {
    return ["同一误报是否在最近 7 天重复出现？", "规则调整后是否需要回溯历史告警？"];
  }
  if (alert.id === "ALT-2026-1042") {
    return [
      "下载脚本是否使用了签名校验绕过或内存加载？",
      "该 IOC 是否也出现在财务团队其他终端？",
      "用户是否已阅读并确认钓鱼邮件来源？"
    ];
  }
  return ["管理员账号是否被多个自动化任务复用？", "除当前来源外是否还有成功认证记录？"];
}

function createStep(trace, tool, input, output, evidenceIds = []) {
  trace.push({
    step: trace.length + 1,
    tool,
    label: toolLabels[tool],
    input,
    output,
    evidenceIds,
    status: "completed"
  });
}

function runTools(alert) {
  const trace = [];
  const evidence = [];
  const alertEvents = getEventsForAlert(alert.id);
  const alertEventsById = new Map(alertEvents.map((event) => [event.id, event]));
  const asset = assets[alert.entity.host] ?? null;
  const user = users[alert.entity.user] ?? null;
  const tree = processTrees[alert.entity.host] ?? [];
  const observables = extractObservables(alert, alertEvents);
  const intelResults = observables
    .map((value) => ({ value, ...(threatIntel[value] ?? null) }))
    .filter((item) => item.reputation);
  const relatedAlerts = alerts.filter(
    (candidate) =>
      candidate.id !== alert.id &&
      (candidate.entity.host === alert.entity.host ||
        candidate.entity.user === alert.entity.user)
  );

  createStep(
    trace,
    "search_events",
    { alertId: alert.id, timeWindow: "±30m" },
    `命中 ${alertEvents.length} 条事件，覆盖 ${unique(alertEvents.map((event) => event.source)).join("、")}`,
    alertEvents.map((event) => event.id)
  );

  for (const event of alertEvents) {
    evidence.push({
      id: event.id,
      source: event.source,
      timestamp: event.timestamp,
      title: event.message,
      summary: `${event.host} · ${event.user}`,
      raw: event.raw
    });
  }

  if (tree.length > 0) {
    const root = tree[0];
    createStep(
      trace,
      "get_process_tree",
      { host: alert.entity.host },
      `还原 ${tree.length} 个进程：${tree.map((process) => process.name).join(" → ")}`,
      []
    );
    evidence.push({
      id: `PROC-${alert.entity.host}`,
      source: "EDR",
      timestamp: alert.createdAt,
      title: `进程树：${root.name} → ${tree.slice(1).map((item) => item.name).join(" → ")}`,
      summary: "父子进程与命令行为恶意下载链提供直接证据。",
      raw: tree.map((item) => `${item.pid}/${item.ppid} ${item.commandLine}`).join("\n")
    });
  }

  if (observables.length > 0) {
    const matched = intelResults.length;
    createStep(
      trace,
      "lookup_observables",
      { observables },
      matched
        ? `${matched} 个可观察对象命中情报，${intelResults.filter((item) => item.reputation === "malicious").length} 个判定为恶意`
        : "未命中情报库，需结合行为判断",
      intelResults.map((item) => `TI-${item.value}`)
    );
    for (const item of intelResults) {
      evidence.push({
        id: `TI-${item.value}`,
        source: item.source,
        timestamp: item.lastSeen,
        title: `${item.value} 信誉：${item.reputation}`,
        summary: item.summary,
        raw: `labels=${item.labels.join(",")} confidence=${item.confidence}`
      });
    }
  }

  if (asset) {
    const signalText = [
      `业务关键度 ${asset.criticality}`,
      asset.edrOnline ? "EDR 在线" : "EDR 离线",
      asset.sensitiveData.length ? `敏感数据：${asset.sensitiveData.join("、")}` : "无标记敏感数据"
    ];
    createStep(
      trace,
      "get_asset_context",
      { host: alert.entity.host },
      signalText.join("；"),
      [`ASSET-${asset.hostname}`]
    );
    evidence.push({
      id: `ASSET-${asset.hostname}`,
      source: "CMDB",
      timestamp: alert.createdAt,
      title: `${asset.hostname}（${asset.criticality}）`,
      summary: `${asset.owner}；${asset.os}；${asset.sensitiveData.join("、") || "无敏感数据标签"}`,
      raw: `criticality=${asset.criticality} edr_online=${asset.edrOnline} isolation=${asset.isolationSupported}`
    });
  }

  if (user) {
    createStep(
      trace,
      "get_user_context",
      { user: alert.entity.user },
      `${user.department}，${user.privileged ? "高权限账号" : "普通账号"}，MFA ${user.mfaEnabled ? "启用" : "未启用"}`,
      [`USER-${alert.entity.user}`]
    );
    evidence.push({
      id: `USER-${alert.entity.user}`,
      source: "Identity Inventory",
      timestamp: alert.createdAt,
      title: `${user.displayName}（${alert.entity.user}）`,
      summary: `${user.department}；${user.privileged ? "特权账号" : "普通账号"}；MFA ${user.mfaEnabled ? "启用" : "未启用"}`,
      raw: `privileged=${user.privileged} mfa=${user.mfaEnabled} password_age_days=${user.lastPasswordChangeDays}`
    });
  }

  createStep(
    trace,
    "find_related_alerts",
    { host: alert.entity.host, user: alert.entity.user, timeWindow: "±24h" },
    relatedAlerts.length
      ? `关联 ${relatedAlerts.length} 条告警：${relatedAlerts.map((item) => item.id).join("、")}`
      : "未发现同主机或同账号的关联告警",
    relatedAlerts.map((item) => item.id)
  );

  return {
    trace,
    evidence,
    alertEvents,
    alertEventsById,
    asset,
    user,
    intelResults,
    relatedAlerts,
    signals: collectSignals(alert, alertEvents, intelResults, asset, user)
  };
}

export function investigateAlert(alertId) {
  const alert = findAlert(alertId);
  if (!alert) {
    throw new Error(`未找到告警：${alertId}`);
  }

  const context = runTools(alert);
  const verdict = decideVerdict(context.signals);
  const score = riskScore(alert, context.signals);
  const confidence = confidenceFor(verdict, score);

  return {
    caseId: `CASE-${alert.id.replace("ALT-", "")}`,
    alertId: alert.id,
    title: alert.title,
    status: "completed",
    createdAt: new Date().toISOString(),
    verdict,
    riskLevel: riskLevel(score, verdict),
    riskScore: score,
    riskBreakdown: explainRisk(alert, context.signals),
    confidence,
    summary: summaryFor(alert, verdict, context.signals),
    impact: impactFor(alert, verdict),
    attackPath: attackPath(alert),
    evidence: context.evidence,
    trace: context.trace,
    observables: context.intelResults.map((item) => ({
      value: item.value,
      type: item.type,
      reputation: item.reputation,
      confidence: item.confidence,
      labels: item.labels
    })),
    techniques: techniqueMap(alert, context.signals),
    recommendedActions: actionsFor(alert, verdict),
    openQuestions: openQuestionsFor(alert, verdict),
    relatedAlerts: context.relatedAlerts.map((item) => ({
      id: item.id,
      title: item.title,
      severity: item.severity
    })),
    telemetryGaps: alert.kind === "endpoint"
      ? ["未接入内存扫描结果", "邮件网关未提供附件沙箱详细报告"]
      : []
  };
}

export function investigateAll() {
  return alerts.map((alert) => investigateAlert(alert.id));
}
