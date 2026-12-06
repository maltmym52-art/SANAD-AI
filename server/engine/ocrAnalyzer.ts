import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { createWorker, type Worker } from "tesseract.js";
import { analyzeMessage, type MessageAnalysisResult } from "./analyzer.ts";

const moduleRequire =
  typeof import.meta?.url === "string" && import.meta.url
    ? createRequire(import.meta.url)
    : createRequire(path.resolve(process.cwd(), "package.json"));

export type SupportedImageMime = "image/png" | "image/jpeg" | "image/webp";

export interface OcrSuccessResult {
  success: true;
  extracted_text: string;
  ocr_confidence: number;
  image_info: {
    mime_type: SupportedImageMime;
    size_bytes: number;
  };
  text_analysis: MessageAnalysisResult | null;
}

export interface OcrErrorResult {
  success: false;
  error: string;
}

export const MAX_IMAGE_SIZE_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Validates image file using binary magic bytes rather than trusting MIME headers or file extensions.
 */
export function detectImageMimeFromMagicBytes(
  buffer: Buffer
): SupportedImageMime | null {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) {
    return null;
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return "image/png";
  }

  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }

  // WEBP: RIFF....WEBP
  if (
    buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
    buffer.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }

  return null;
}

let cachedTessdataDir: string | null = null;

function ensureLocalTessdataDir(): string {
  if (cachedTessdataDir && fs.existsSync(cachedTessdataDir)) {
    return cachedTessdataDir;
  }

  const targetDir = path.join(os.tmpdir(), "sanad-ai-tessdata");
  fs.mkdirSync(targetDir, { recursive: true });

  const araInfo = moduleRequire("@tesseract.js-data/ara") as { langPath: string };
  const engInfo = moduleRequire("@tesseract.js-data/eng") as { langPath: string };

  const files: Array<{ src: string; dest: string }> = [
    {
      src: path.join(araInfo.langPath, "ara.traineddata.gz"),
      dest: path.join(targetDir, "ara.traineddata.gz"),
    },
    {
      src: path.join(engInfo.langPath, "eng.traineddata.gz"),
      dest: path.join(targetDir, "eng.traineddata.gz"),
    },
  ];

  for (const { src, dest } of files) {
    if (!fs.existsSync(dest) && fs.existsSync(src)) {
      fs.copyFileSync(src, dest);
    }
  }

  cachedTessdataDir = targetDir;
  return targetDir;
}

let workerPromise: Promise<Worker> | null = null;
let ocrQueue: Promise<unknown> = Promise.resolve();

async function getOcrWorker(): Promise<Worker> {
  if (!workerPromise) {
    const langPath = ensureLocalTessdataDir();
    workerPromise = createWorker(["ara", "eng"], 1, {
      langPath,
      cachePath: langPath,
      gzip: true,
    }).catch((err) => {
      workerPromise = null;
      throw err;
    });
  }
  return workerPromise;
}

export async function terminateOcrWorker(): Promise<void> {
  if (workerPromise) {
    try {
      const worker = await workerPromise;
      await worker.terminate();
    } catch {
      // Ignore cleanup errors
    } finally {
      workerPromise = null;
    }
  }
}

export function validateImageBuffer(
  buffer: Buffer
): { ok: true; mimeType: SupportedImageMime; sizeBytes: number } | { ok: false; error: string } {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return {
      ok: false,
      error: "ملف الصورة فارغ أو غير صالح",
    };
  }

  if (buffer.length > MAX_IMAGE_SIZE_BYTES) {
    return {
      ok: false,
      error: "حجم الصورة يتجاوز الحد المسموح به (5 ميجابايت)",
    };
  }

  const detectedMime = detectImageMimeFromMagicBytes(buffer);
  if (!detectedMime) {
    return {
      ok: false,
      error: "صيغة الملف غير مدعومة. الصيغ المسموحة فقط: PNG وJPG وJPEG وWEBP",
    };
  }

  return {
    ok: true,
    mimeType: detectedMime,
    sizeBytes: buffer.length,
  };
}

export async function extractTextAndAnalyzeImage(
  buffer: Buffer
): Promise<OcrSuccessResult | OcrErrorResult> {
  const validation = validateImageBuffer(buffer);
  if (!validation.ok) {
    return {
      success: false,
      error: validation.error,
    };
  }

  const detectedMime = validation.mimeType;

  const runTask = async (): Promise<OcrSuccessResult | OcrErrorResult> => {
    try {
      const worker = await getOcrWorker();

      const recognizeWithTimeout = Promise.race([
        worker.recognize(buffer),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("OCR_TIMEOUT")), 35000)
        ),
      ]);

      const { data } = await recognizeWithTimeout;
      const extractedText = (data.text || "").trim();
      const confidence = Math.round(data.confidence || 0);

      let textAnalysis: MessageAnalysisResult | null = null;
      if (extractedText.length > 0) {
        const analyzed = analyzeMessage(extractedText);
        if (!("error" in analyzed)) {
          textAnalysis = analyzed;
        }
      }

      return {
        success: true,
        extracted_text: extractedText,
        ocr_confidence: confidence,
        image_info: {
          mime_type: detectedMime,
          size_bytes: buffer.length,
        },
        text_analysis: textAnalysis,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg === "OCR_TIMEOUT") {
        return {
          success: false,
          error: "انتهت المهلة الزمنية لاستخراج النص من الصورة، حاول بصورة أوضح أو أصغر حجماً",
        };
      }
      console.error("OCR error:", msg);
      return {
        success: false,
        error: "تعذر قراءة الصورة أو استخراج النص منها، تأكد من أن الصورة غير تالفة",
      };
    }
  };

  // Serialize worker usage safely so concurrent requests don't collide on one Tesseract worker
  const queued = ocrQueue.then(runTask, runTask);
  ocrQueue = queued.catch(() => undefined);
  return queued;
}
