import { analyzeUrl } from "./urlAnalyzer.js";

export interface IndicatorDetail {
  category: string;
  severity: "high" | "medium" | "low";
  weight: number;
  evidence: string;
  explanation: string;
}

export interface MessageAnalysisResult {
  risk_score: number;
  risk_level: string;
  findings: string[];
  indicator_details: IndicatorDetail[];
  extracted_urls: string[];
  is_defensive_context: boolean;
  confidence_note: string;
  message: string;
  recommendation: string;
  disclaimer: string;
}

export interface AnalysisError {
  error: string;
}

interface PatternRule {
  category: string;
  severity: "high" | "medium" | "low";
  weight: number;
  explanation: string;
  patterns: RegExp[];
}

export function normalizeArabicText(input: string): string {
  return input
    // Remove Arabic diacritics (tashkeel) and tatweel
    .replace(/[\u064B-\u065F\u0670\u0640]/g, "")
    // Normalize Alef forms
    .replace(/[أإآٱ]/g, "ا")
    // Normalize Teh Marbuta & Alef Maksura
    .replace(/ة/g, "ه")
    .replace(/ى/g, "ي")
    // Normalize Arabic-Indic digits to Western digits
    .replace(/[٠-٩]/g, (d) => String("٠١٢٣٤٥٦٧٨٩".indexOf(d)))
    // Collapse whitespace
    .replace(/\s+/g, " ")
    .trim();
}

const MESSAGE_RULES: PatternRule[] = [
  {
    category: "طلب رمز التحقق أو التفعيل (OTP)",
    severity: "high",
    weight: 35,
    explanation:
      "تطلب الرسالة رمز تحقق أو كود تفعيل؛ وهو أسلوب شائع للاستيلاء على الحسابات البنكية والمحافظ وتطبيقات التواصل.",
    patterns: [
      /(?:ارسل|اعطنا|زودنا|اكتب|ادخل|شارك|تأكيد|تاكيد|أرسل).*?(?:رمز التحقق|كود التحقق|كود التفعيل|رمز التفعيل|الرمز السري|الكود المرسل|otp)/i,
      /رمز التحقق|رمز\s*o\s*t\s*p|كود التفعيل|كود التحقق|رمز التفعيل/i,
      /(?:verification|activation|security|confirm(?:ation)?)\s*(?:code|otp|pin)/i,
      /(?:share|send|provide|enter|reply with)\s*(?:the\s*)?(?:code|otp|6[- ]digit)/i,
    ],
  },
  {
    category: "طلب بيانات حساسة أو كلمات مرور",
    severity: "high",
    weight: 35,
    explanation:
      "تشير الرسالة إلى طلب كلمات مرور أو بيانات بطاقات أو وثائق شخصية حساسة لا تطلبها الجهات الرسمية عبر الرسائل.",
    patterns: [
      /كلمه المرور|كلمه السر|الرقم السري|بيانات بطاقتك|رقم البطاقه|رمز الامان|بيانات الدخول|صوره البطاقه|صوره الجواز|رقم الحساب البنكي/i,
      /(?:password|passcode|pin\s*number|card\s*number|cvv|cvc|bank\s*details|login\s*credentials)/i,
    ],
  },
  {
    category: "طلبات مالية أو رسوم استلام مشبوهة",
    severity: "high",
    weight: 30,
    explanation:
      "تتضمن الرسالة طلباً لدفع رسوم مسبقة أو تحويل مبلغ أو رقم حوالة كشرط لاستلام جائزة أو خدمة أو مساعدة.",
    patterns: [
      /رسوم استلام|رسوم شحن|رسوم تخليص|رسوم تفعيل|رسوم تسجيل|ادفع.{0,20}للاستلام|حول مبلغ|ارسال مبلغ|ارسل الحواله|رقم الحواله|تامين مسترد|ايداع مبلغ/i,
      /(?:pay\s*(?:a\s*)?fee|processing\s*fee|advance\s*fee|wire\s*transfer|send\s*money|claim\s*fee|release\s*funds)/i,
    ],
  },
  {
    category: "جوائز وهمية أو منح ومساعدات مضللة",
    severity: "medium",
    weight: 25,
    explanation:
      "تستخدم الوعود بجوائز مالية أو سلال غذائية أو باقات مجانية كطُعم لاستدراج الضحايا لروابط تصيد أو سحب بيانات.",
    patterns: [
      /مبروك.{0,25}(?:ربحت|فزت)|فزت.{0,20}جائزه|جائزه ماليه|اربح الان|سحب عشوائي|تم اختيار رقمك/i,
      /(?:منحه ماليه|مساعده نقديه|مساعدات ماليه|سله غذائيه|تسجيل المساعدات|صرف المساعدات).{0,30}(?:رابط|اضغط|سجل|تواصل|ارسل)/i,
      /(?:رصيد مجاني|جيجا مجانيه|باقه مجانيه|شحن مجاني|نت مجاني)/i,
      /(?:congratulations.{0,20}won|cash\s*prize|claim\s*your\s*(?:prize|reward)|selected\s*winner|free\s*grant|lottery)/i,
    ],
  },
  {
    category: "أساليب الاستعجال والضغط النفسي أو التهديد",
    severity: "medium",
    weight: 20,
    explanation:
      "يعتمد المحتالون على خلق ذعر أو استعجال زمني لمنع الضحية من التفكير والتحقق من المصدر الحقيقي.",
    patterns: [
      /بشكل عاجل|خلال دقائق|خلال ساعات|فورا|اخر فرصه|قبل انتهاء المهله|مهله محدده/i,
      /حسابك.{0,25}(?:سيتم اغلاقه|سيتم ايقافه|سيتم حظره|معلق|مقيد)|تجميد الحساب|ايقاف البطاقه|مساءله قانونيه/i,
      /(?:urgent|immediately|within\s*\d+\s*(?:minutes|hours)|act\s*now|last\s*chance|account\s*(?:suspended|locked|restricted)|legal\s*action)/i,
    ],
  },
  {
    category: "دعوة للتواصل عبر قنوات غير رسمية لإتمام إجراء مالي",
    severity: "medium",
    weight: 15,
    explanation:
      "توجيه المستخدم للتواصل مع أرقام خاصة عبر واتساب أو تيليجرام بدلاً من القنوات الرسمية الموثقة للمؤسسة.",
    patterns: [
      /(?:تواصل|راسلنا|كلمنا).{0,25}(?:واتس|واتساب|تيليجرام|على الرقم).{0,40}(?:جائزه|حواله|مساعده|حساب|تفعيل|تحديث|جيجا|رصيد)/i,
      /(?:wa\.me|t\.me)\/[a-z0-9_+-]+/i,
    ],
  },
];

const YEMEN_TARGETED_ENTITY_PATTERN =
  /(?:الكريمي|ام فلوس|ون كاش|وان كاش|جيب|فلوسك|موبايل موني|كاك بنك|محفظه كاش|يمن موبايل|سبافون|يمن نت|عدن نت|البنك المركزي|برنامج الغذاء|الاغاثه|kuraimi|mfloos|onecash|jaib|floosak|yemen\s*mobile|sabafon|cac\s*bank)/i;

const ACTION_OR_LURE_PATTERN =
  /(?:تحديث|تفعيل|حظر|ايقاف|معلق|رمز|كود|جائزه|ربحت|منحه|مساعده|حواله|رسوم|اضغط|رابط|http|www\.|verify|update|suspend|otp|prize|claim)/i;

const DEFENSIVE_WARNING_PATTERNS: RegExp[] = [
  /لا تشارك\s*(?:هذا\s*)?(?:الرمز|الكود|رمز التحقق|كلمه المرور|الرقم السري)/i,
  /لا ترسل\s*(?:هذا\s*)?(?:الرمز|الكود|رمز التحقق|البيانات)/i,
  /تجنب\s*(?:اعطاء|مشاركه)\s*(?:الرمز|كلمه المرور|بياناتك)/i,
  /لن نطلب منك|لن يطلب البنك|لا تشاركه مع احد|لا تفصح عن/i,
  /(?:never|do not|don't)\s*(?:share|give|disclose)\s*(?:this\s*)?(?:code|otp|password|pin)/i,
];

const URL_EXTRACT_REGEX =
  /(?:https?:\/\/[^\s<>"'`]+|www\.[^\s<>"'`]+|(?:[a-z0-9-]+\.)+(?:com|net|org|ye|xyz|top|click|ly|co|gd|io|me|tk|ml|ga|cf|info|vip|icu)(?:\/[^\s<>"'`]*)?)/gi;

function extractEvidenceSnippet(source: string, pattern: RegExp): string {
  const match = source.match(pattern);
  if (!match || !match[0]) return "";
  const snippet = match[0].trim();
  return snippet.length > 80 ? `${snippet.slice(0, 77)}...` : snippet;
}

export function analyzeMessage(
  message: unknown
): MessageAnalysisResult | AnalysisError {
  if (typeof message !== "string" || !message.trim()) {
    return {
      error: "الرجاء إدخال رسالة صحيحة",
    };
  }

  const trimmed = message.trim();
  if (trimmed.length > 10000) {
    return {
      error: "الرسالة طويلة جداً (الحد الأقصى 10,000 حرف)",
    };
  }

  const normalized = normalizeArabicText(trimmed);
  const findings: string[] = [];
  const indicatorDetails: IndicatorDetail[] = [];
  let score = 0;

  for (const rule of MESSAGE_RULES) {
    for (const pattern of rule.patterns) {
      if (pattern.test(normalized)) {
        findings.push(rule.category);
        const evidence =
          extractEvidenceSnippet(normalized, pattern) || rule.category;
        indicatorDetails.push({
          category: rule.category,
          severity: rule.severity,
          weight: rule.weight,
          evidence,
          explanation: rule.explanation,
        });
        score += rule.weight;
        break;
      }
    }
  }

  // Yemen-specific brand impersonation check (requires lure/action context to avoid false positives)
  const yemenEntityMatch = normalized.match(YEMEN_TARGETED_ENTITY_PATTERN);
  if (yemenEntityMatch && ACTION_OR_LURE_PATTERN.test(normalized)) {
    const category = "استخدام اسم جهة مالية أو خدمية مستهدفة في اليمن";
    findings.push(category);
    indicatorDetails.push({
      category,
      severity: "medium",
      weight: 20,
      evidence: yemenEntityMatch[0],
      explanation:
        "تم ذكر جهة مالية أو شركة اتصالات أو مبادرة إغاثية محلية بالتزامن مع طلب إجراء أو عرض أو رابط؛ يُنصح بالتحقق عبر القنوات الرسمية فقط.",
    });
    score += 20;
  }

  // Extract and analyze embedded URLs locally
  const rawUrls = trimmed.match(URL_EXTRACT_REGEX) ?? [];
  const extractedUrls = Array.from(
    new Set(rawUrls.map((u) => u.replace(/[.,،؛:!؟)\]]+$/, "")))
  ).slice(0, 10);

  let hasSuspiciousUrl = false;
  for (const candidateUrl of extractedUrls) {
    const urlRes = analyzeUrl(candidateUrl);
    if (!("error" in urlRes)) {
      if (urlRes.risk_score >= 15) {
        hasSuspiciousUrl = true;
        const urlFinding = `وجود رابط بمؤشرات اشتباه (${urlRes.hostname})`;
        if (!findings.includes(urlFinding)) {
          findings.push(urlFinding);
          const urlWeight = Math.min(30, Math.round(urlRes.risk_score * 0.6));
          indicatorDetails.push({
            category: urlFinding,
            severity: urlRes.risk_score >= 40 ? "high" : "medium",
            weight: urlWeight,
            evidence: urlRes.hostname,
            explanation: `تم رصد مؤشرات في الرابط المرفق: ${urlRes.findings.join("، ")}.`,
          });
          score += urlWeight;
        }
      }
    }
  }

  // False-positive dampening for defensive security alerts / legitimate OTP notices
  const isDefensiveContext = DEFENSIVE_WARNING_PATTERNS.some((p) =>
    p.test(normalized)
  );
  const hasFinancialOrPrizeLure = indicatorDetails.some(
    (d) =>
      d.category.includes("طلبات مالية") ||
      d.category.includes("جوائز وهمية") ||
      d.category.includes("غير رسمية")
  );

  let confidenceNote =
    "التقييم تقديري مبني على مطابقة الأنماط النصية ومؤشرات الاحتيال الشائعة محلياً ودولياً.";

  if (isDefensiveContext && !hasSuspiciousUrl && !hasFinancialOrPrizeLure) {
    score = Math.max(0, score - 45);
    confidenceNote =
      "تتضمن الرسالة عبارة تحذيرية بعدم مشاركة البيانات، وهو ما يظهر غالباً في الإشعارات الرسمية التوعوية؛ مع ذلك تأكد من هوية المرسل ولا تتعامل مع أي طلبات جانبية.";
  }

  score = Math.min(Math.max(score, 0), 100);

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
      "مؤشرات احتيال قوية: لا تشارك أي رموز تحقق أو كلمات مرور، ولا تضغط على الروابط أو تحول أموالاً. تواصل مباشرة مع الجهة الرسمية عبر رقمها الموثق.";
  } else if (score >= 25) {
    recommendation =
      "توجد مؤشرات تستدعي الحذر: تحقّق من هوية المرسل عبر قناة رسمية مستقلة قبل اتخاذ أي إجراء مالي أو فتح أي رابط.";
  } else if (isDefensiveContext) {
    recommendation =
      "تبدو الصياغة قريبة من الإشعارات التحذيرية المعتادة؛ ومع ذلك لا تشارك رموز التحقق مع أي شخص يدّعي أنه من الدعم الفني.";
  } else {
    recommendation =
      "لم تُكتشف مؤشرات احتيال بارزة ضمن القواعد المحلية، لكن ذلك لا يضمن أن الرسالة آمنة بنسبة 100%. تحقّق دائماً من مصدر الرسائل غير المتوقعة.";
  }

  return {
    risk_score: score,
    risk_level: level,
    findings,
    indicator_details: indicatorDetails,
    extracted_urls: extractedUrls,
    is_defensive_context: isDefensiveContext,
    confidence_note: confidenceNote,
    message: trimmed,
    recommendation,
    disclaimer:
      "هذا الفحص إرشادي وتقديري ولا يضمن اكتشاف جميع أساليب الاحتيال الحديثة.",
  };
}
