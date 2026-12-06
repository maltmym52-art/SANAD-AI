import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express, {
  type NextFunction,
  type Request,
  type Response,
} from "express";
import multer from "multer";
import { analyzeMessage } from "./server/engine/analyzer.ts";
import { analyzeUrl } from "./server/engine/urlAnalyzer.ts";
import {
  analyzeWithAi,
  type AiGenerateOptions,
} from "./server/engine/aiAnalyzer.ts";
import {
  extractTextAndAnalyzeImage,
  MAX_IMAGE_SIZE_BYTES,
  validateImageBuffer,
} from "./server/engine/ocrAnalyzer.ts";

const currentFilename =
  typeof import.meta?.url === "string" && import.meta.url
    ? fileURLToPath(import.meta.url)
    : path.resolve(process.cwd(), "server.ts");
const currentDirname = path.dirname(currentFilename);
const frontendDir = path.resolve(currentDirname, "frontend");

interface RateLimitBucket {
  count: number;
  resetAt: number;
}

function createRateLimiter(maxRequests: number, windowMs: number) {
  const buckets = new Map<string, RateLimitBucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip || req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const existing = buckets.get(key);

    if (!existing || now >= existing.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      // Prune stale buckets occasionally to prevent unbounded memory growth
      if (buckets.size > 1000) {
        for (const [ip, bucket] of buckets.entries()) {
          if (now >= bucket.resetAt) buckets.delete(ip);
        }
      }
      next();
      return;
    }

    if (existing.count >= maxRequests) {
      res.status(429).json({
        success: false,
        error: "تم تجاوز الحد المسموح من الطلبات مؤقتاً. يرجى الانتظار دقيقة والمحاولة مجدداً.",
      });
      return;
    }

    existing.count += 1;
    next();
  };
}

export interface CreateAppOptions {
  aiOptions?: AiGenerateOptions;
  disableRateLimit?: boolean;
}

export function createApp(options: CreateAppOptions = {}) {
  const app = express();
  app.disable("x-powered-by");

  // Security headers
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), microphone=(), geolocation=()"
    );
    res.setHeader(
      "Content-Security-Policy",
      [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data: blob:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
      ].join("; ")
    );
    next();
  });

  app.use(express.json({ limit: "1mb" }));

  // Handle malformed JSON payloads cleanly
  app.use(
    (
      err: SyntaxError & { status?: number; type?: string },
      _req: Request,
      res: Response,
      next: NextFunction
    ) => {
      if (err instanceof SyntaxError && err.status === 400) {
        res.status(400).json({ error: "صيغة الطلب JSON غير صالحة" });
        return;
      }
      next(err);
    }
  );

  const generalLimiter = options.disableRateLimit
    ? (_req: Request, _res: Response, next: NextFunction) => next()
    : createRateLimiter(60, 60_000);

  const heavyLimiter = options.disableRateLimit
    ? (_req: Request, _res: Response, next: NextFunction) => next()
    : createRateLimiter(20, 60_000);

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_IMAGE_SIZE_BYTES,
      files: 1,
    },
    fileFilter: (_req, file, cb) => {
      const allowedMimes = new Set([
        "image/png",
        "image/jpeg",
        "image/jpg",
        "image/webp",
      ]);
      if (!allowedMimes.has(file.mimetype.toLowerCase())) {
        cb(new Error("INVALID_FILE_TYPE"));
        return;
      }
      cb(null, true);
    },
  });

  const apiRouter = express.Router();

  apiRouter.get("/health", (_req: Request, res: Response) => {
    res.json({
      ok: true,
      project: "SANAD AI",
      capabilities: {
        local_message: true,
        local_url: true,
        local_ocr: true,
        ai_configured: Boolean(process.env.GEMINI_API_KEY),
      },
    });
  });

  apiRouter.post("/analyze", generalLimiter, (req: Request, res: Response) => {
    const data = req.body;

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      res.status(400).json({ error: "طلب غير صالح" });
      return;
    }

    const message = (data as Record<string, unknown>).message;

    if (typeof message !== "string") {
      res.status(400).json({ error: "يجب إرسال رسالة نصية" });
      return;
    }

    if (message.length > 10000) {
      res.status(400).json({ error: "الرسالة طويلة جداً (الحد الأقصى 10,000 حرف)" });
      return;
    }

    const result = analyzeMessage(message);

    if ("error" in result) {
      res.status(400).json(result);
      return;
    }

    res.json({
      success: true,
      project: "SANAD AI",
      analysis: result,
    });
  });

  apiRouter.post("/analyze-url", generalLimiter, (req: Request, res: Response) => {
    const data = req.body;

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      res.status(400).json({ error: "طلب غير صالح" });
      return;
    }

    const url = (data as Record<string, unknown>).url;

    if (typeof url !== "string") {
      res.status(400).json({ error: "يجب إرسال رابط نصي" });
      return;
    }

    if (url.length > 2048) {
      res.status(400).json({ error: "الرابط طويل جداً (الحد الأقصى 2048 حرفاً)" });
      return;
    }

    const result = analyzeUrl(url);

    if ("error" in result) {
      res.status(400).json(result);
      return;
    }

    res.json({
      success: true,
      project: "SANAD AI",
      analysis: result,
    });
  });

  apiRouter.post("/ai-analyze", heavyLimiter, async (req: Request, res: Response) => {
    const data = req.body;

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      res.status(400).json({ error: "طلب غير صالح" });
      return;
    }

    const payload = data as Record<string, unknown>;
    const content = payload.content;

    if (typeof content !== "string" || !content.trim()) {
      res.status(400).json({ error: "يجب إدخال محتوى للتحليل" });
      return;
    }

    if (content.length > 10000) {
      res.status(400).json({ error: "المحتوى طويل جداً (الحد الأقصى 10,000 حرف)" });
      return;
    }

    const contentType = payload.content_type ?? "message";

    if (contentType !== "message" && contentType !== "url") {
      res.status(400).json({ error: "نوع المحتوى غير مدعوم" });
      return;
    }

    const localFallback =
      contentType === "url" ? analyzeUrl(content) : analyzeMessage(content);

    const result = await analyzeWithAi(
      content,
      contentType,
      options.aiOptions
    );

    if (!result.success) {
      const status =
        result.error_code === "RATE_LIMITED"
          ? 429
          : result.error_code === "TIMEOUT"
            ? 504
            : 502;
      res.status(status).json({
        success: false,
        error: result.error,
        error_code: result.error_code,
        local_fallback: "error" in localFallback ? null : localFallback,
      });
      return;
    }

    res.json({
      success: true,
      project: "SANAD AI",
      analysis: result,
      local_summary: "error" in localFallback ? null : localFallback,
    });
  });

  apiRouter.post("/analyze-image", heavyLimiter, (req: Request, res: Response) => {
    upload.single("image")(req, res, async (uploadErr: unknown) => {
      if (uploadErr) {
        if (uploadErr instanceof multer.MulterError) {
          if (uploadErr.code === "LIMIT_FILE_SIZE") {
            res.status(413).json({
              success: false,
              error: "حجم الصورة يتجاوز الحد الأقصى المسموح به (5 ميجابايت)",
            });
            return;
          }
          res.status(400).json({
            success: false,
            error: "تعذر رفع الملف، تحقق من اختيار صورة صالحة",
          });
          return;
        }

        if (
          uploadErr instanceof Error &&
          uploadErr.message === "INVALID_FILE_TYPE"
        ) {
          res.status(400).json({
            success: false,
            error:
              "نوع الملف غير مسموح. الصيغ المدعومة هي: PNG وJPG وJPEG وWEBP فقط.",
          });
          return;
        }

        res.status(400).json({
          success: false,
          error: "فشل استقبال الصورة المرفوعة",
        });
        return;
      }

      if (!req.file || !req.file.buffer) {
        res.status(400).json({
          success: false,
          error: "الرجاء اختيار صورة لرفعها وتحليلها",
        });
        return;
      }

      const validation = validateImageBuffer(req.file.buffer);
      if (!validation.ok) {
        res.status(400).json({
          success: false,
          error: validation.error,
        });
        return;
      }

      const mode =
        req.body && typeof req.body === "object"
          ? (req.body as Record<string, unknown>).mode
          : "local";

      const isServerless = Boolean(
        process.env.AWS_LAMBDA_FUNCTION_NAME || process.env.NETLIFY
      );

      let extractedText = "";
      let ocrConfidence = 0;
      let textAnalysis = null;

      // On serverless free-tier (10s limit) in AI mode, prioritize fast Gemini Vision directly
      if (!(isServerless && mode === "ai")) {
        const ocrResult = await extractTextAndAnalyzeImage(req.file.buffer);
        if (ocrResult.success) {
          extractedText = ocrResult.extracted_text;
          ocrConfidence = ocrResult.ocr_confidence;
          textAnalysis = ocrResult.text_analysis;
        } else if (mode !== "ai") {
          res.status(400).json({
            success: false,
            error: ocrResult.error,
          });
          return;
        }
      }

      let aiAnalysis: Record<string, unknown> | null = null;
      let aiWarning: string | null = null;

      if (mode === "ai") {
        const aiRes = await analyzeWithAi(
          extractedText || "فحص لقطة الشاشة المرفقة واستخراج أي نص مشبوه فيها",
          "image",
          {
            ...options.aiOptions,
            image: {
              buffer: req.file.buffer,
              mimeType: validation.mimeType,
            },
            extractedText,
          }
        );

        if (aiRes.success) {
          aiAnalysis = {
            model: aiRes.model,
            analysis: aiRes.analysis,
          };
        } else {
          aiWarning = aiRes.error;
        }
      }

      res.json({
        success: true,
        project: "SANAD AI",
        analysis: {
          extracted_text: extractedText,
          ocr_confidence: ocrConfidence,
          image_info: {
            mime_type: validation.mimeType,
            size_bytes: validation.sizeBytes,
          },
          text_analysis: textAnalysis,
          ai_analysis: aiAnalysis,
          ai_warning: aiWarning,
        },
      });
    });
  });

  apiRouter.use((_req: Request, res: Response) => {
    res.status(404).json({
      success: false,
      error: "مسار API المطلوب غير موجود",
    });
  });

  app.use(["/api", "/.netlify/functions/api"], apiRouter);

  app.use(express.static(frontendDir));

  app.get("/", (_req: Request, res: Response) => {
    res.sendFile(path.join(frontendDir, "index.html"));
  });

  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    console.error("Unhandled server error:", err instanceof Error ? err.message : String(err));
    if (
      req.path.startsWith("/api") ||
      req.path.startsWith("/.netlify/functions/api")
    ) {
      res.status(500).json({
        success: false,
        error: "حدث خطأ غير متوقع في الخادم",
      });
      return;
    }
    res.status(500).send("Internal Server Error");
  });

  return app;
}

let isMainEntry = false;
if (typeof process.argv[1] === "string" && typeof import.meta?.url === "string" && import.meta.url) {
  try {
    isMainEntry =
      fs.realpathSync(process.argv[1]) === fs.realpathSync(currentFilename);
  } catch {
    isMainEntry = path.resolve(process.argv[1]) === currentFilename;
  }
}

if (isMainEntry) {
  const app = createApp();
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, "0.0.0.0", () => {
    console.log(`SANAD AI server listening on http://0.0.0.0:${port}`);
  });
}
