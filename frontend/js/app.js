const messageInput = document.getElementById("message");
const analyzeBtn = document.getElementById("analyze-btn");
const resultBox = document.getElementById("result");
const loadingPanel = document.getElementById("loading-state");
const loadingTitle = document.getElementById("loading-title");
const loadingSubtitle = document.getElementById("loading-subtitle");
const errorBanner = document.getElementById("error-banner");
const charCount = document.getElementById("char-count");

const messageTab = document.getElementById("message-tab");
const urlTab = document.getElementById("url-tab");
const imageTab = document.getElementById("image-tab");
const inputLabel = document.getElementById("input-label");
const textInputPanel = document.getElementById("text-input-panel");
const imageInputPanel = document.getElementById("image-input-panel");

const localModeBtn = document.getElementById("local-mode");
const aiModeBtn = document.getElementById("ai-mode");

const dropzone = document.getElementById("image-dropzone");
const imageFileInput = document.getElementById("image-file-input");
const dropzonePrompt = document.getElementById("dropzone-prompt");
const imagePreviewWrap = document.getElementById("image-preview-wrap");
const imagePreview = document.getElementById("image-preview");
const imageFileName = document.getElementById("image-file-name");
const imageFileSize = document.getElementById("image-file-size");
const clearImageBtn = document.getElementById("clear-image-btn");

const historyList = document.getElementById("history-list");
const clearHistoryBtn = document.getElementById("clear-history-btn");
const toastEl = document.getElementById("toast");

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);
const HISTORY_KEY = "sanad_scan_history_v1";

let currentTab = "message"; // "message" | "url" | "image"
let analysisMode = "local"; // "local" | "ai"
let selectedImageFile = null;
let previewObjectUrl = null;
let lastShareText = "";
let toastTimer = null;

const EXAMPLES = {
  "scam-yemen": {
    tab: "message",
    text: "عاجل من خدمة عملاء الكريمي: سيتم إيقاف حسابك خلال ساعات. لتفادي التجميد يرجى إرسال رمز التحقق OTP المرسل إليك عبر الرابط: http://kuraimi-verify-login.xyz/confirm",
  },
  "phish-url": {
    tab: "url",
    text: "http://onecash-secure-verify.xyz/login?account=update",
  },
  "safe-notice": {
    tab: "message",
    text: "رمز التحقق الخاص بك هو 482910. تنبيه أمني: لا تشارك هذا الرمز مع أي شخص أو موظف دعم فني.",
  },
};

function showToast(message) {
  toastEl.textContent = message;
  toastEl.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.hidden = true;
  }, 2600);
}

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (typeof text === "string") el.textContent = text;
  return el;
}

function setAnalysisMode(mode) {
  analysisMode = mode;
  localModeBtn.classList.toggle("active", mode === "local");
  aiModeBtn.classList.toggle("active", mode === "ai");
}

localModeBtn.addEventListener("click", () => setAnalysisMode("local"));
aiModeBtn.addEventListener("click", () => setAnalysisMode("ai"));

function setTab(tab) {
  currentTab = tab;

  const tabs = [
    { el: messageTab, name: "message" },
    { el: urlTab, name: "url" },
    { el: imageTab, name: "image" },
  ];

  tabs.forEach(({ el, name }) => {
    const active = name === tab;
    el.classList.toggle("active", active);
    el.setAttribute("aria-selected", String(active));
  });

  textInputPanel.hidden = tab === "image";
  imageInputPanel.hidden = tab !== "image";

  if (tab === "message") {
    inputLabel.textContent = "نص الرسالة المشبوهة";
    messageInput.placeholder =
      "الصق نص الرسالة هنا (بالعربية أو الإنجليزية)... مثال: مبروك ربحت جائزة مالية، أرسل رمز التحقق للاستلام.";
  } else if (tab === "url") {
    inputLabel.textContent = "الرابط المشبوه";
    messageInput.placeholder =
      "أدخل الرابط هنا دون فتحه، مثال: https://example.com/login";
  }

  hideFeedback();
}

messageTab.addEventListener("click", () => setTab("message"));
urlTab.addEventListener("click", () => setTab("url"));
imageTab.addEventListener("click", () => setTab("image"));

messageInput.addEventListener("input", () => {
  charCount.textContent = `${messageInput.value.length} / 10000`;
});

// Quick examples
document.querySelectorAll(".example-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.getAttribute("data-example");
    const example = EXAMPLES[key];
    if (!example) return;
    setTab(example.tab);
    messageInput.value = example.text;
    charCount.textContent = `${example.text.length} / 10000`;
    messageInput.focus();
  });
});

// Image selection & preview
function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function clearSelectedImage() {
  selectedImageFile = null;
  imageFileInput.value = "";
  if (previewObjectUrl) {
    URL.revokeObjectURL(previewObjectUrl);
    previewObjectUrl = null;
  }
  imagePreview.removeAttribute("src");
  imagePreviewWrap.hidden = true;
  dropzonePrompt.hidden = false;
}

function handleSelectedFile(file) {
  hideFeedback();
  if (!file) return;

  if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
    showError("صيغة الملف غير مدعومة. الصيغ المسموحة فقط: PNG وJPG وJPEG وWEBP.");
    return;
  }

  if (file.size > MAX_IMAGE_BYTES) {
    showError("حجم الصورة يتجاوز الحد المسموح به (5 ميجابايت).");
    return;
  }

  clearSelectedImage();
  selectedImageFile = file;
  previewObjectUrl = URL.createObjectURL(file);
  imagePreview.src = previewObjectUrl;
  imageFileName.textContent = file.name || "صورة مرفوعة";
  imageFileSize.textContent = formatFileSize(file.size);
  dropzonePrompt.hidden = true;
  imagePreviewWrap.hidden = false;
}

dropzone.addEventListener("click", (e) => {
  if (e.target === clearImageBtn) return;
  imageFileInput.click();
});

dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    imageFileInput.click();
  }
});

imageFileInput.addEventListener("change", () => {
  if (imageFileInput.files && imageFileInput.files[0]) {
    handleSelectedFile(imageFileInput.files[0]);
  }
});

clearImageBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  clearSelectedImage();
  hideFeedback();
});

dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});

dropzone.addEventListener("dragleave", () => {
  dropzone.classList.remove("dragover");
});

dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  const file = e.dataTransfer?.files?.[0];
  if (file) {
    setTab("image");
    handleSelectedFile(file);
  }
});

// Support pasting screenshots directly
window.addEventListener("paste", (e) => {
  const items = e.clipboardData?.items;
  if (!items) return;
  for (const item of items) {
    if (item.type.startsWith("image/")) {
      const file = item.getAsFile();
      if (file) {
        setTab("image");
        handleSelectedFile(file);
        showToast("تم لصق الصورة بنجاح");
      }
      break;
    }
  }
});

function hideFeedback() {
  errorBanner.hidden = true;
  errorBanner.textContent = "";
  resultBox.hidden = true;
  resultBox.replaceChildren();
}

function showLoading(title, subtitle) {
  loadingTitle.textContent = title;
  loadingSubtitle.textContent = subtitle;
  loadingPanel.hidden = false;
}

function hideLoading() {
  loadingPanel.hidden = true;
}

function showError(message) {
  hideLoading();
  errorBanner.textContent = message;
  errorBanner.hidden = false;
}

function getRiskClassSuffix(level, score) {
  if (level === "مرتفع" || score >= 60) return "high";
  if (level === "متوسط" || score >= 25) return "medium";
  return "low";
}

function buildResultToolbar(titleText) {
  const top = createEl("div", "result-top");
  const heading = createEl("h3", "result-heading", titleText);
  const actions = createEl("div", "result-actions");

  const copyBtn = createEl("button", "secondary-btn", "نسخ التقرير");
  copyBtn.type = "button";
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastShareText);
      showToast("تم نسخ التقرير إلى الحافظة");
    } catch {
      showToast("تعذر النسخ التلقائي؛ يمكنك تحديد النص ونسخه يدوياً");
    }
  });

  const shareBtn = createEl("button", "secondary-btn", "مشاركة النتيجة");
  shareBtn.type = "button";
  shareBtn.addEventListener("click", async () => {
    if (navigator.share) {
      try {
        await navigator.share({
          title: "تقرير سَنَد AI الأمني",
          text: lastShareText,
        });
        return;
      } catch (err) {
        if (err && err.name === "AbortError") return;
      }
    }
    try {
      await navigator.clipboard.writeText(lastShareText);
      showToast("تم نسخ ملخص التقرير للمشاركة");
    } catch {
      showToast("المشاركة غير مدعومة في هذا المتصفح");
    }
  });

  const resetBtn = createEl("button", "secondary-btn", "فحص جديد");
  resetBtn.type = "button";
  resetBtn.addEventListener("click", () => {
    hideFeedback();
    if (currentTab === "image") {
      clearSelectedImage();
    } else {
      messageInput.value = "";
      charCount.textContent = "0 / 10000";
      messageInput.focus();
    }
  });

  actions.append(copyBtn, shareBtn, resetBtn);
  top.append(heading, actions);
  return top;
}

function renderLocalRiskBlock(analysis, titleLabel = "نتيجة التحليل المحلي") {
  const score = Number(analysis.risk_score ?? 0);
  const level = String(analysis.risk_level ?? "منخفض");
  const suffix = getRiskClassSuffix(level, score);

  const summaryBox = createEl("div", "risk-summary-box");
  const riskRow = createEl("div", "risk-row");

  const badge = createEl(
    "span",
    `risk-label-badge risk-${suffix}`,
    `مستوى الخطورة التقديري: ${level}`
  );
  const scoreSpan = createEl(
    "span",
    "risk-score-text tabular-num",
    `${score}%`
  );

  riskRow.append(badge, scoreSpan);

  const track = createEl("div", "risk-bar-track");
  const fill = createEl("div", `risk-bar-fill risk-fill-${suffix}`);
  fill.style.width = `${Math.max(4, Math.min(score, 100))}%`;
  track.appendChild(fill);

  summaryBox.append(riskRow, track);

  if (analysis.confidence_note) {
    summaryBox.appendChild(createEl("p", "risk-note", analysis.confidence_note));
  }

  const wrapper = createEl("div", "result-sections-group");
  wrapper.style.display = "flex";
  wrapper.style.flexDirection = "column";
  wrapper.style.gap = "14px";
  wrapper.appendChild(summaryBox);

  // Indicators
  const indicatorsBlock = createEl("div", "result-block");
  indicatorsBlock.appendChild(createEl("h4", "", `${titleLabel} — المؤشرات المرصودة`));

  const details = Array.isArray(analysis.indicator_details)
    ? analysis.indicator_details
    : [];

  if (details.length > 0) {
    const ul = createEl("ul", "indicator-list");
    details.forEach((item) => {
      const li = createEl("li", "indicator-item");
      const head = createEl("div", "indicator-head");
      head.appendChild(
        createEl("span", "indicator-title", item.category || item.indicator || "مؤشر")
      );
      const sevMap = { high: "تأثير مرتفع", medium: "تأثير متوسط", low: "تأثير منخفض" };
      head.appendChild(
        createEl("span", "severity-tag", sevMap[item.severity] || "")
      );
      li.appendChild(head);

      if (item.explanation) {
        li.appendChild(createEl("p", "indicator-desc", item.explanation));
      }
      if (item.evidence) {
        li.appendChild(
          createEl("p", "indicator-evidence", `الجزء المستند إليه: "${item.evidence}"`)
        );
      }
      ul.appendChild(li);
    });
    indicatorsBlock.appendChild(ul);
  } else if (Array.isArray(analysis.findings) && analysis.findings.length > 0) {
    const ul = createEl("ul", "indicator-list");
    analysis.findings.forEach((f) => {
      ul.appendChild(createEl("li", "indicator-item", f));
    });
    indicatorsBlock.appendChild(ul);
  } else {
    indicatorsBlock.appendChild(
      createEl(
        "p",
        "indicator-desc",
        "لم تُرصد مؤشرات احتيال معروفة ضمن القواعد المحلية الحالية."
      )
    );
  }
  wrapper.appendChild(indicatorsBlock);

  // Extracted URLs (rendered strictly as plain text, never clickable)
  if (Array.isArray(analysis.extracted_urls) && analysis.extracted_urls.length > 0) {
    const urlBlock = createEl("div", "result-block");
    urlBlock.appendChild(
      createEl("h4", "", "روابط مرصودة داخل النص (معروضة كنص غير قابل للنقر للسلامة)")
    );
    const list = createEl("ul", "safe-url-list");
    analysis.extracted_urls.forEach((u) => {
      list.appendChild(createEl("li", "safe-url-item mono", u));
    });
    urlBlock.appendChild(list);
    wrapper.appendChild(urlBlock);
  }

  // Recommendation
  const recBlock = createEl("div", "result-block");
  recBlock.appendChild(createEl("h4", "", "التوصية الأمنية"));
  recBlock.appendChild(createEl("p", "indicator-desc", analysis.recommendation || ""));
  wrapper.appendChild(recBlock);

  if (analysis.disclaimer) {
    wrapper.appendChild(createEl("p", "disclaimer-note", analysis.disclaimer));
  }

  return wrapper;
}

function renderAiMarkdownSections(markdownText, modelName) {
  const container = createEl("div", "ai-sections");
  const headerInfo = createEl(
    "p",
    "disclaimer-note",
    `التقرير الذكي المتقدم (${modelName})`
  );
  container.appendChild(headerInfo);

  const lines = String(markdownText || "").split(/\r?\n/);
  let currentCard = null;
  let currentList = null;

  const ensureCard = (title) => {
    currentCard = createEl("div", "ai-section-card");
    currentCard.appendChild(createEl("h4", "", title));
    currentList = null;
    container.appendChild(currentCard);
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith("## ") || line.startsWith("# ")) {
      ensureCard(line.replace(/^#+\s*/, ""));
      continue;
    }

    if (!currentCard) {
      ensureCard("ملخص التحليل الذكي");
    }

    if (line.startsWith("- ") || line.startsWith("* ")) {
      if (!currentList) {
        currentList = document.createElement("ul");
        currentCard.appendChild(currentList);
      }
      currentList.appendChild(
        createEl("li", "", line.replace(/^[-*]\s+/, "").replace(/\*\*/g, ""))
      );
    } else {
      currentList = null;
      currentCard.appendChild(createEl("p", "", line.replace(/\*\*/g, "")));
    }
  }

  return container;
}

function buildPlainReportText(title, score, level, findings, recommendation, extraText) {
  const lines = [
    `تقرير سَنَد AI — ${title}`,
    typeof score === "number" ? `درجة الخطورة التقديرية: ${score}% (${level})` : "",
    findings?.length ? `المؤشرات:\n- ${findings.join("\n- ")}` : "",
    recommendation ? `التوصية: ${recommendation}` : "",
    extraText || "",
    "ملاحظة: التحليل تقديري ولا يضمن الأمان بنسبة 100%.",
  ].filter(Boolean);
  return lines.join("\n\n");
}

function displayLocalResult(analysis, modeLabel) {
  resultBox.replaceChildren();
  lastShareText = buildPlainReportText(
    modeLabel,
    analysis.risk_score,
    analysis.risk_level,
    analysis.findings,
    analysis.recommendation
  );
  resultBox.appendChild(buildResultToolbar(modeLabel));
  resultBox.appendChild(renderLocalRiskBlock(analysis));
  resultBox.hidden = false;
}

function displayAiResult(aiData, localSummary, fallbackWarning) {
  resultBox.replaceChildren();
  const reportTitle = "نتيجة التحليل الذكي (Gemini AI)";
  lastShareText = aiData?.analysis
    ? `${reportTitle}\n\n${aiData.analysis}`
    : buildPlainReportText(
        "بديل التحليل المحلي",
        localSummary?.risk_score,
        localSummary?.risk_level,
        localSummary?.findings,
        localSummary?.recommendation
      );

  resultBox.appendChild(buildResultToolbar(reportTitle));

  if (fallbackWarning) {
    resultBox.appendChild(createEl("div", "warning-note", fallbackWarning));
  }

  if (aiData?.analysis) {
    resultBox.appendChild(
      renderAiMarkdownSections(aiData.analysis, aiData.model || "Gemini")
    );
  }

  if (localSummary) {
    resultBox.appendChild(
      renderLocalRiskBlock(localSummary, "المطابقة المحلية المساندة")
    );
  }

  resultBox.hidden = false;
}

function displayImageResult(imageResult) {
  resultBox.replaceChildren();

  const textAnalysis = imageResult.text_analysis;
  const aiAnalysis = imageResult.ai_analysis;

  lastShareText = buildPlainReportText(
    "تحليل صورة ولقطة شاشة (OCR)",
    textAnalysis?.risk_score,
    textAnalysis?.risk_level,
    textAnalysis?.findings,
    textAnalysis?.recommendation,
    imageResult.extracted_text
      ? `النص المستخرج:\n${imageResult.extracted_text}`
      : "لم يُستخرج نص واضح من الصورة."
  );

  if (aiAnalysis?.analysis) {
    lastShareText += `\n\nالتحليل الذكي:\n${aiAnalysis.analysis}`;
  }

  resultBox.appendChild(buildResultToolbar("نتيجة تحليل الصورة (OCR)"));

  if (imageResult.ai_warning) {
    resultBox.appendChild(
      createEl(
        "div",
        "warning-note",
        `${imageResult.ai_warning} — تم عرض نتيجة استخراج النص والتحليل المحلي أدناه.`
      )
    );
  }

  // OCR extracted text block
  const ocrBlock = createEl("div", "result-block");
  ocrBlock.appendChild(
    createEl(
      "h4",
      "",
      `النص المستخرج من الصورة (دقة القراءة التقديرية: ${imageResult.ocr_confidence ?? 0}%)`
    )
  );
  ocrBlock.appendChild(
    createEl(
      "div",
      "ocr-text-box",
      imageResult.extracted_text ||
        "لم يتم العثور على نص واضح داخل الصورة. يمكنك استخدام التحليل الذكي لفحص العناصر البصرية في اللقطة."
    )
  );
  resultBox.appendChild(ocrBlock);

  if (aiAnalysis?.analysis) {
    resultBox.appendChild(
      renderAiMarkdownSections(aiAnalysis.analysis, aiAnalysis.model || "Gemini")
    );
  }

  if (textAnalysis) {
    resultBox.appendChild(renderLocalRiskBlock(textAnalysis, "تحليل النص المستخرج"));
  }

  resultBox.hidden = false;
}

// Local Scan History (Privacy-preserving)
function maskSensitiveNumbers(text) {
  return String(text || "").replace(/\d{5,}/g, (match) => {
    if (match.length <= 4) return match;
    return `${match.slice(0, 2)}****${match.slice(-2)}`;
  });
}

function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveHistoryEntry(entry) {
  try {
    const items = loadHistory();
    items.unshift(entry);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 10)));
    renderHistory();
  } catch {
    // Ignore storage quota or private-mode errors gracefully
  }
}

function renderHistory() {
  const items = loadHistory();
  historyList.replaceChildren();

  if (items.length === 0) {
    historyList.appendChild(
      createEl(
        "div",
        "history-empty",
        "لا توجد عمليات فحص مسجلة بعد. عند إجراء فحص سيظهر ملخصه الآمن هنا."
      )
    );
    return;
  }

  items.forEach((item) => {
    const row = createEl("div", "history-item");
    const main = createEl("div", "history-item-main");

    const meta = createEl("div", "history-meta");
    meta.appendChild(createEl("span", "", item.typeLabel || "فحص"));
    meta.appendChild(createEl("span", "", "·"));
    meta.appendChild(createEl("span", "", item.modeLabel || "محلي"));
    meta.appendChild(createEl("span", "", "·"));
    meta.appendChild(createEl("span", "tabular-num", item.time || ""));

    const preview = createEl("p", "history-preview", item.preview || "");
    main.append(meta, preview);

    const suffix = getRiskClassSuffix(item.riskLevel, item.riskScore);
    const badge = createEl(
      "span",
      `risk-label-badge risk-${suffix} tabular-num`,
      typeof item.riskScore === "number"
        ? `${item.riskLevel} · ${item.riskScore}%`
        : item.riskLevel || "مكتمل"
    );

    row.append(main, badge);
    historyList.appendChild(row);
  });
}

clearHistoryBtn.addEventListener("click", () => {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Ignore
  }
  renderHistory();
  showToast("تم مسح سجل الفحوصات المحلية");
});

async function safeFetchJson(url, fetchOptions, timeoutMs = 24000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      ...fetchOptions,
      signal: controller.signal,
    });
    const rawText = await response.text();
    let data = null;
    try {
      data = rawText ? JSON.parse(rawText) : null;
    } catch {
      data = null;
    }
    return { response, data, isJson: data !== null };
  } finally {
    clearTimeout(timer);
  }
}

async function runLocalFallback(tab, value) {
  const localEndpoint = tab === "url" ? "/api/analyze-url" : "/api/analyze";
  const localBody = tab === "url" ? { url: value } : { message: value };
  const { response, data } = await safeFetchJson(
    localEndpoint,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(localBody),
    },
    10000
  );
  if (response.ok && data?.success && data.analysis) {
    return data.analysis;
  }
  return null;
}

// Submit analysis
analyzeBtn.addEventListener("click", async () => {
  hideFeedback();

  if (currentTab === "image") {
    if (!selectedImageFile) {
      showError("الرجاء اختيار صورة أو لصق لقطة شاشة قبل بدء التحليل.");
      return;
    }

    analyzeBtn.disabled = true;
    showLoading(
      "جارٍ استخراج النص من الصورة (OCR) وتحليلها...",
      analysisMode === "ai"
        ? "يتم استخراج النص محلياً ثم إرسال الصورة والنص للفحص المتقدم."
        : "يتم استخراج النص وفحص المؤشرات محلياً بأمان."
    );

    try {
      const formData = new FormData();
      formData.append("image", selectedImageFile);
      formData.append("mode", analysisMode);

      const { response, data, isJson } = await safeFetchJson(
        "/api/analyze-image",
        { method: "POST", body: formData },
        45000
      );

      if (!isJson) {
        throw new Error(
          "استغرق تحليل الصورة وقتاً أطول من المتوقع. جرب الوضع المحلي السريع أو صورة أصغر حجماً."
        );
      }

      if (!response.ok || !data.success) {
        throw new Error(data.error || "حدث خطأ أثناء تحليل الصورة.");
      }

      hideLoading();
      displayImageResult(data.analysis);

      const ta = data.analysis.text_analysis;
      saveHistoryEntry({
        typeLabel: "صورة (OCR)",
        modeLabel: analysisMode === "ai" ? "ذكاء اصطناعي + محلي" : "محلي",
        preview: maskSensitiveNumbers(
          (data.analysis.extracted_text || selectedImageFile.name || "صورة").slice(0, 80)
        ),
        riskScore: ta?.risk_score,
        riskLevel: ta?.risk_level || "فحص بصري",
        time: new Date().toLocaleTimeString("ar-YE", {
          hour: "2-digit",
          minute: "2-digit",
        }),
      });
    } catch (err) {
      const msg =
        err?.name === "AbortError"
          ? "انتهت المهلة الزمنية لمعالجة الصورة. حاول بصورة أوضح أو استخدم الوضع المحلي."
          : err?.message || "تعذر الاتصال بالخادم أثناء تحليل الصورة.";
      showError(msg);
    } finally {
      analyzeBtn.disabled = false;
    }
    return;
  }

  // Message or URL
  const value = messageInput.value.trim();
  if (!value) {
    showError(
      currentTab === "url"
        ? "الرجاء إدخال الرابط المراد فحصه."
        : "الرجاء إدخال نص الرسالة المراد فحصها."
    );
    return;
  }

  analyzeBtn.disabled = true;
  const isAI = analysisMode === "ai";
  showLoading(
    isAI ? "جارٍ التحليل الذكي عبر Gemini..." : "جارٍ الفحص المحلي السريع...",
    isAI
      ? "قد يستغرق الفحص بضع ثوانٍ، وسيتم توفير التحليل المحلي تلقائياً عند تعذر الاتصال."
      : "يتم فحص المحتوى وفق القواعد الأمنية المحلية."
  );

  try {
    const endpoint = isAI
      ? "/api/ai-analyze"
      : currentTab === "message"
        ? "/api/analyze"
        : "/api/analyze-url";

    const body = isAI
      ? { content: value, content_type: currentTab }
      : currentTab === "message"
        ? { message: value }
        : { url: value };

    const { response, data, isJson } = await safeFetchJson(
      endpoint,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
      isAI ? 24000 : 10000
    );

    if (!isJson) {
      if (isAI) {
        const fallback = await runLocalFallback(currentTab, value);
        if (fallback) {
          hideLoading();
          displayAiResult(
            null,
            fallback,
            "تعذر تلقي رد من خدمة الذكاء الاصطناعي ضمن المهلة — تم عرض التحليل المحلي السريع تلقائياً:"
          );
          saveHistoryEntry({
            typeLabel: currentTab === "url" ? "رابط" : "رسالة",
            modeLabel: "بديل محلي",
            preview: maskSensitiveNumbers(value.slice(0, 80)),
            riskScore: fallback.risk_score,
            riskLevel: fallback.risk_level,
            time: new Date().toLocaleTimeString("ar-YE", {
              hour: "2-digit",
              minute: "2-digit",
            }),
          });
          return;
        }
      }
      throw new Error("استجابة الخادم غير صالحة مؤقتاً، يرجى المحاولة مجدداً.");
    }

    if (!response.ok || !data.success) {
      if (isAI && data.local_fallback) {
        hideLoading();
        displayAiResult(
          null,
          data.local_fallback,
          `${data.error || "تعذر الاتصال بخدمة Gemini."} — تم تفعيل بديل التحليل المحلي بنجاح:`
        );
        saveHistoryEntry({
          typeLabel: currentTab === "url" ? "رابط" : "رسالة",
          modeLabel: "بديل محلي",
          preview: maskSensitiveNumbers(value.slice(0, 80)),
          riskScore: data.local_fallback.risk_score,
          riskLevel: data.local_fallback.risk_level,
          time: new Date().toLocaleTimeString("ar-YE", {
            hour: "2-digit",
            minute: "2-digit",
          }),
        });
        return;
      }

      throw new Error(data.error || "حدث خطأ أثناء التحليل.");
    }

    hideLoading();
    if (isAI) {
      displayAiResult(data.analysis, data.local_summary, null);
      saveHistoryEntry({
        typeLabel: currentTab === "url" ? "رابط" : "رسالة",
        modeLabel: "ذكاء اصطناعي",
        preview: maskSensitiveNumbers(value.slice(0, 80)),
        riskScore: data.local_summary?.risk_score,
        riskLevel: data.local_summary?.risk_level || "تحليل ذكي",
        time: new Date().toLocaleTimeString("ar-YE", {
          hour: "2-digit",
          minute: "2-digit",
        }),
      });
    } else {
      const modeTitle =
        currentTab === "url" ? "نتيجة فحص الرابط" : "نتيجة فحص الرسالة";
      displayLocalResult(data.analysis, modeTitle);
      saveHistoryEntry({
        typeLabel: currentTab === "url" ? "رابط" : "رسالة",
        modeLabel: "محلي",
        preview: maskSensitiveNumbers(value.slice(0, 80)),
        riskScore: data.analysis.risk_score,
        riskLevel: data.analysis.risk_level,
        time: new Date().toLocaleTimeString("ar-YE", {
          hour: "2-digit",
          minute: "2-digit",
        }),
      });
    }
  } catch (err) {
    if (isAI && err?.name === "AbortError") {
      try {
        const fallback = await runLocalFallback(currentTab, value);
        if (fallback) {
          hideLoading();
          displayAiResult(
            null,
            fallback,
            "استغرقت خدمة الذكاء الاصطناعي وقتاً أطول من المعتاد — تم عرض التحليل المحلي السريع تلقائياً:"
          );
          return;
        }
      } catch {
        // Fall through to error banner
      }
    }
    showError(err?.message || "تعذر الاتصال بالخادم.");
  } finally {
    analyzeBtn.disabled = false;
  }
});

// Initialize
renderHistory();
