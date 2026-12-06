import net from "node:net";

export interface UrlIndicatorDetail {
  indicator: string;
  severity: "high" | "medium" | "low";
  weight: number;
  explanation: string;
}

export interface UrlAnalysisResult {
  url: string;
  hostname: string;
  protocol: string;
  port: string;
  tld: string;
  is_ip: boolean;
  is_shortener: boolean;
  matched_brands: string[];
  risk_score: number;
  risk_level: string;
  findings: string[];
  indicator_details: UrlIndicatorDetail[];
  recommendation: string;
  disclaimer: string;
  checked_locally: boolean;
  network_request_made: boolean;
}

export interface UrlAnalysisError {
  error: string;
}

const SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
  "goo.gl",
  "ow.ly",
  "bit.do",
  "s.id",
  "rebrand.ly",
  "lnkd.in",
  "tiny.cc",
  "v.gd",
  "cli.re",
  "urlz.fr",
  "0rz.tw",
  "q.gs",
  "adf.ly",
  "t.ly",
  "shrtco.de",
]);

const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "click",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "buzz",
  "vip",
  "icu",
  "work",
  "cam",
  "loan",
  "win",
  "bid",
  "support",
  "quest",
]);

const DECEPTIVE_WORDS = [
  "verify",
  "login",
  "signin",
  "secure",
  "account",
  "update",
  "prize",
  "bonus",
  "claim",
  "wallet",
  "otp",
  "confirm",
  "suspend",
  "unlock",
  "banking",
  "gift",
  "aid",
  "grant",
];

const BRAND_RULES: Array<{
  name: string;
  patterns: RegExp[];
  officialDomains: string[];
}> = [
  {
    name: "الكريمي / mFloos",
    patterns: [/kuraimi/i, /kura1mi/i, /mfloos/i, /mfl00s/i],
    officialDomains: ["kuraimibank.com"],
  },
  {
    name: "ون كاش (OneCash)",
    patterns: [/onecash/i, /one-cash/i, /0necash/i],
    officialDomains: ["onecash.ye"],
  },
  {
    name: "جيب (Jaib)",
    patterns: [/\bjaib\b/i, /jaib-/i, /-jaib/i],
    officialDomains: ["jaib.ye"],
  },
  {
    name: "فلوسك (Floosak)",
    patterns: [/floosak/i, /fl00sak/i],
    officialDomains: ["floosak.ye"],
  },
  {
    name: "يمن موبايل / سبأفون",
    patterns: [/yemenmobile/i, /yemen-mobile/i, /sabafon/i, /sabaf0n/i],
    officialDomains: ["yemenmobile.com.ye", "sabafon.com"],
  },
  {
    name: "PayPal",
    patterns: [/paypal/i, /paypa1/i, /pаypal/i],
    officialDomains: ["paypal.com"],
  },
  {
    name: "WhatsApp",
    patterns: [/whatsapp/i, /whatsap/i],
    officialDomains: ["whatsapp.com", "wa.me"],
  },
  {
    name: "Google",
    patterns: [/google/i, /g00gle/i, /goog1e/i],
    officialDomains: ["google.com"],
  },
  {
    name: "Microsoft",
    patterns: [/microsoft/i, /micros0ft/i, /outlook/i],
    officialDomains: ["microsoft.com", "outlook.com", "live.com"],
  },
  {
    name: "Facebook / Meta",
    patterns: [/facebook/i, /faceb00k/i],
    officialDomains: ["facebook.com", "fb.com"],
  },
  {
    name: "Binance",
    patterns: [/binance/i, /b1nance/i],
    officialDomains: ["binance.com"],
  },
];

function isOfficialDomain(hostname: string, officialList: string[]): boolean {
  const clean = hostname.toLowerCase();
  return officialList.some(
    (dom) => clean === dom || clean.endsWith(`.${dom}`)
  );
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function analyzeUrl(
  rawUrl: unknown
): UrlAnalysisResult | UrlAnalysisError {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { error: "الرجاء إدخال رابط صحيح" };
  }

  let url = rawUrl.trim();

  if (url.length > 2048) {
    return { error: "الرابط طويل جداً (الحد الأقصى 2048 حرفاً)" };
  }

  if (/[\s\u0000-\u001F]/.test(url)) {
    return { error: "الرابط يحتوي على مسافات أو محارف تحكم غير مسموحة" };
  }

  // Explicitly block dangerous non-web schemes before normalization
  const explicitSchemeMatch = url.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (explicitSchemeMatch) {
    const rawScheme = explicitSchemeMatch[1].toLowerCase();
    if (rawScheme !== "http" && rawScheme !== "https") {
      return { error: "نوع الرابط غير مدعوم أو غير آمن (يُسمح فقط بـ http و https)" };
    }
  } else {
    url = "https://" + url;
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { error: "صيغة الرابط غير صحيحة" };
  }

  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return { error: "نوع الرابط غير مدعوم" };
  }

  const hostname = parsed.hostname;
  if (!hostname || (!hostname.includes(".") && net.isIP(hostname.replace(/^\[|\]$/g, "")) === 0 && hostname !== "localhost")) {
    return { error: "تعذر تحديد نطاق صالح للرابط" };
  }

  const lowerHost = hostname.toLowerCase();
  const cleanIpHost =
    lowerHost.startsWith("[") && lowerHost.endsWith("]")
      ? lowerHost.slice(1, -1)
      : lowerHost;

  const findings: string[] = [];
  const indicatorDetails: UrlIndicatorDetail[] = [];
  let score = 0;

  const addFinding = (
    name: string,
    severity: "high" | "medium" | "low",
    weight: number,
    explanation: string
  ) => {
    if (!findings.includes(name)) {
      findings.push(name);
      indicatorDetails.push({
        indicator: name,
        severity,
        weight,
        explanation,
      });
      score += weight;
    }
  };

  // 1. Credentials before @ in authority
  const hasAtAuthority = /^https?:\/\/[^/?#]*@/.test(url);
  if (parsed.username !== "" || parsed.password !== "" || hasAtAuthority) {
    addFinding(
      "وجود بيانات قبل علامة @ في الرابط",
      "high",
      30,
      "تُستخدم علامة @ أحياناً لخداع المستخدم وإظهار اسم نطاق موثوق قبل العلامة بينما الوجهة الفعلية هي النطاق الذي يليها."
    );
  }

  // 2. Direct IP address instead of domain name
  const ipVersion = net.isIP(cleanIpHost);
  const isIp = ipVersion !== 0;
  if (isIp) {
    const isPrivate =
      (ipVersion === 4 && isPrivateOrReservedIpv4(cleanIpHost)) ||
      cleanIpHost === "::1";
    addFinding(
      isPrivate
        ? "استخدام عنوان IP محلي أو داخلي بدلاً من النطاق"
        : "استخدام عنوان IP مباشر بدلاً من اسم نطاق",
      "high",
      25,
      "المؤسسات والبنوك الموثوقة تستخدم نطاقات رسمية واضحة بدلاً من عناوين IP رقمية مباشرة."
    );
  } else if (lowerHost === "localhost") {
    addFinding(
      "الرابط يشير إلى عنوان محلي (localhost)",
      "medium",
      20,
      "الروابط الموجهة إلى جهازك المحلي قد تُستخدم في محاولات استغلال أو اختبار غير مألوف."
    );
  }

  // 3. Punycode / Homograph non-ASCII characters
  const hasNonAsciiInRaw = /[^\x00-\x7F]/.test(rawUrl.split(/[/?#]/)[2] || rawUrl);
  if (lowerHost.includes("xn--") || hasNonAsciiInRaw) {
    addFinding(
      "استخدام نطاق بأحرف دولية مشفرة أو متشابهة بصرياً (Punycode)",
      "high",
      25,
      "قد يستخدم المهاجمون أحرفاً من لغات أخرى تبدو مطابقة للأحرف الإنجليزية لانتحال أسماء مواقع مشهورة."
    );
  }

  // 4. URL shorteners
  const isShortener = SHORTENERS.has(lowerHost);
  if (isShortener) {
    addFinding(
      "استخدام رابط مختصر يخفي الوجهة النهائية",
      "medium",
      20,
      "الروابط المختصرة تخفي عنوان الموقع الحقيقي الذي ستنتقل إليه، ويستغلها المحتالون بكثرة."
    );
  }

  // 5. Unencrypted HTTP
  if (scheme === "http") {
    addFinding(
      "استخدام اتصال HTTP غير مشفر",
      "medium",
      15,
      "الاتصال عبر HTTP لا يشفر البيانات المرسلة، ولا ينبغي أبداً إدخال كلمات مرور أو بيانات مالية في موقع بدون HTTPS."
    );
  }

  // 6. TLD check
  const hostLabels = lowerHost.split(".").filter(Boolean);
  const tld = !isIp && hostLabels.length >= 2 ? hostLabels[hostLabels.length - 1] : "";
  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    addFinding(
      `استخدام امتداد نطاق شائع في حملات التصيد (.${tld})`,
      "medium",
      15,
      `الامتداد .${tld} يُستخدم بكثرة في النطاقات المؤقتة ومواقع الاحتيال منخفضة التكلفة.`
    );
  }

  // 7. Brand lookalike / impersonation
  const matchedBrands: string[] = [];
  for (const rule of BRAND_RULES) {
    const matchesPattern = rule.patterns.some((p) => p.test(lowerHost));
    if (matchesPattern && !isOfficialDomain(lowerHost, rule.officialDomains)) {
      matchedBrands.push(rule.name);
    }
  }
  if (matchedBrands.length > 0) {
    addFinding(
      `اشتباه في انتحال أو تقليد علامة تجارية (${matchedBrands.join("، ")})`,
      "high",
      30,
      "يحتوي اسم النطاق على اسم علامة أو خدمة معروفة لكنه لا يطابق نطاقها الرسمي الموثق."
    );
  }

  // 8. Deceptive keywords in hostname or path/query
  const deceptiveInHost = DECEPTIVE_WORDS.filter((word) =>
    lowerHost.includes(word)
  );
  const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();
  const deceptiveInPath = DECEPTIVE_WORDS.filter((word) =>
    pathAndQuery.includes(word)
  );

  if (deceptiveInHost.length > 0) {
    addFinding(
      "وجود كلمات استدراج أمني أو مالي داخل اسم النطاق",
      "medium",
      15,
      `يحتوي النطاق على مصطلحات مثل (${deceptiveInHost.slice(0, 3).join("، ")}) لإيهام الضحية بالثقة.`
    );
  } else if (deceptiveInPath.length >= 2) {
    addFinding(
      "وجود كلمات تصيد شائعة في مسار الرابط",
      "low",
      10,
      `يحتوي مسار الرابط على مصطلحات استدراج (${deceptiveInPath.slice(0, 3).join("، ")}).`
    );
  }

  // 9. Excessive subdomains or unusual port or heavy hyphens
  if (!isIp && hostLabels.length >= 4) {
    addFinding(
      "تعدد مفرط في النطاقات الفرعية",
      "low",
      10,
      "تُضاف عدة نطاقات فرعية أحياناً لإبعاد النطاق الحقيقي عن نظر المستخدم على شاشة الهاتف."
    );
  }

  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    addFinding(
      `استخدام منفذ شبكة غير اعتيادي (${parsed.port})`,
      "medium",
      15,
      "المواقع الرسمية تستخدم المنافذ القياسية (80/443)، واستخدام منافذ أخرى في الروابط العامة مؤشر غير معتاد."
    );
  }

  const hyphenCount = (lowerHost.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    addFinding(
      "كثرة الشرطات (-) داخل اسم النطاق",
      "low",
      10,
      "النطاقات التي تحتوي على شرطات متعددة غالباً ما تُنشأ لتقليد أسماء مواقع رسمية."
    );
  }

  score = Math.min(score, 100);

  let level: string;
  if (score >= 60) {
    level = "مرتفع";
  } else if (score >= 25) {
    level = "متوسط";
  } else {
    level = "منخفض";
  }

  let recommendation: string;
  if (score >= 60) {
    recommendation =
      "تحذير: لا تفتح هذا الرابط ولا تدخل فيه أي بيانات. يحتوي العنوان على عدة مؤشرات تصيد وانتحال عالية الخطورة.";
  } else if (score >= 25) {
    recommendation =
      "تجنب فتح الرابط قبل التحقق من مصدره والجهة المالكة للنطاق، خاصة إذا وصلك من رقم أو حساب غير معروف.";
  } else {
    recommendation =
      "لم تُكتشف مؤشرات التصيد المحددة في بنية الرابط، لكن ذلك لا يضمن أن الموقع آمن بنسبة 100%؛ تحقق دائماً من النطاق قبل إدخال بياناتك.";
  }

  return {
    url: parsed.toString(),
    hostname,
    protocol: scheme,
    port: parsed.port || (scheme === "https" ? "443" : "80"),
    tld,
    is_ip: isIp,
    is_shortener: isShortener,
    matched_brands: matchedBrands,
    risk_score: score,
    risk_level: level,
    findings,
    indicator_details: indicatorDetails,
    recommendation,
    disclaimer:
      "تم الفحص محلياً لبنية الرابط دون فتحه أو الاتصال به لحماية خصوصيتك وأمانك، والنتيجة تقديرية.",
    checked_locally: true,
    network_request_made: false,
  };
}
