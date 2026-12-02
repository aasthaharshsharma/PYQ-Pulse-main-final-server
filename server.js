require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const crypto = require('crypto');
const push = require('./push');
const { createClient } = require('@supabase/supabase-js');

const app = express();

const PORT = Number(process.env.PORT || 4000);
const HOST = process.env.HOST || '0.0.0.0';

const SUPABASE_URL = process.env.SUPABASE_URL || '';

const SUPABASE_ADMIN_KEY =
  process.env.SUPABASE_SECRET_KEY ||
  process.env.SUPABASE_SERVICE_ROLE_KEY ||
  process.env.SUPABASE_ADMIN_KEY ||
  '';

if (!SUPABASE_URL || !SUPABASE_ADMIN_KEY) {
  throw new Error(
    'SUPABASE_URL and SUPABASE_SECRET_KEY (or SUPABASE_SERVICE_ROLE_KEY) are required. Do not use the Supabase anon/publishable key.'
  );
}

function validatePrivilegedSupabaseKey(key) {
  if (key.startsWith('sb_secret_')) return;
  if (key.startsWith('sb_publishable_')) {
    throw new Error(
      'SUPABASE_ADMIN_KEY is a publishable key. Use the Supabase Secret key (sb_secret_...) or legacy service_role key.'
    );
  }
  const parts = key.split('.');
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(
        Buffer.from(parts[1], 'base64url').toString('utf8')
      );
      if (payload.role !== 'service_role') {
        throw new Error('SUPABASE_ADMIN_KEY is not a service_role JWT.');
      }
      return;
    } catch (e) {
      if (e?.message?.includes('service_role JWT')) throw e;
      throw new Error(
        'SUPABASE_ADMIN_KEY is not a valid Supabase Secret/service_role key.'
      );
    }
  }
  throw new Error(
    'SUPABASE_ADMIN_KEY is not a recognized privileged Supabase key.'
  );
}

validatePrivilegedSupabaseKey(SUPABASE_ADMIN_KEY);

const SUPABASE_KEY_PREFIX = (process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ADMIN_KEY || '').slice(0, 10);
console.log('[boot] Supabase key prefix:', SUPABASE_KEY_PREFIX ? SUPABASE_KEY_PREFIX + '...' : '(missing)', '| url host:', (process.env.SUPABASE_URL || '').replace(/^https?:\/\//, '').split('/')[0]);
const supabaseAdmin = createClient(
  SUPABASE_URL,
  SUPABASE_ADMIN_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  }
);

const supabaseAuth = createClient(
  SUPABASE_URL,
  SUPABASE_ADMIN_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  }
);

const supabaseStorage = createClient(
  SUPABASE_URL,
  SUPABASE_ADMIN_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  }
);

const MEDIA_BUCKET = process.env.SUPABASE_MEDIA_BUCKET || 'pyq-pulse-media';
let mediaBucketReady = null;

/*
|--------------------------------------------------------------------------
| Express
|--------------------------------------------------------------------------
*/

app.disable('x-powered-by');
app.disable('etag');

// Admin data must always be fetched fresh. This also prevents stale 304
// responses from making the admin panel display an older exam name.
app.use('/api/admin', (req, res, next) => {
  res.setHeader(
    'Cache-Control',
    'no-store, no-cache, must-revalidate, proxy-revalidate'
  );
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Surrogate-Control', 'no-store');
  next();
});

app.use(helmet());

app.use(
  cors({
    origin:
      process.env.CORS_ORIGIN === '*' || !process.env.CORS_ORIGIN
        ? true
        : process.env.CORS_ORIGIN
            .split(',')
            .map((x) => x.trim()),
    credentials: true,
  })
);

app.use(express.json({ limit: '1mb' }));

// Maintenance mode (Admin > Site Controls). User APIs answer 503 while it is on;
// admin APIs, login/refresh, /api/app-config and /health keep working.
app.use(async (req, res, next) => {
  const path = req.path || '';
  if (!path.startsWith('/api/') || path.startsWith('/api/admin') || path === '/api/app-config') {
    return next();
  }
  try {
    const state = await maintenanceState();
    if (!state.on) return next();
    return res.status(503).json({
      success: false,
      message: state.message,
      code: 'maintenance_mode',
    });
  } catch (_) {
    return next();
  }
});
app.use(morgan('dev'));

/*
|--------------------------------------------------------------------------
| Helpers
|--------------------------------------------------------------------------
*/

const now = () => new Date().toISOString();

const id = (prefix) =>
  `${prefix}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

function response(res, data, status = 200) {
  return res.status(status).json({
    success: true,
    data,
  });
}

function error(res, status, message, code) {
  return res.status(status).json({
    success: false,
    message,
    ...(code ? { code } : {}),
  });
}

function number(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function bool(value) {
  return value === true;
}

function getAdminEmails() {
  return [
    ...new Set(
      String(process.env.ADMIN_EMAILS || '')
        .split(',')
        .map((email) => email.trim().toLowerCase())
        .filter(Boolean)
    ),
  ];
}

function isAdminEmail(email) {
  const adminEmails = getAdminEmails();
  return adminEmails.length > 0 &&
    adminEmails.includes(String(email || '').trim().toLowerCase());
}

/*
|--------------------------------------------------------------------------
| Supabase Media Storage
|--------------------------------------------------------------------------
*/

async function ensureMediaBucket() {
  if (!mediaBucketReady) {
    mediaBucketReady = (async () => {
const { data: buckets, error: listError } =
  await supabaseStorage.storage.listBuckets();
      if (listError) throw listError;
      const existing = (buckets || []).find((b) => b.name === MEDIA_BUCKET);
      if (existing) {
        if (existing.public === false) {
          console.warn(
            `[ADMIN MEDIA] Bucket ${MEDIA_BUCKET} exists but is private; public image URLs may not work.`
          );
        }
        return;
      }
const { error: createError } =
  await supabaseStorage.storage.createBucket(MEDIA_BUCKET, {
        public: true,
        fileSizeLimit: '10MB',
      });
      if (createError && !/already exists/i.test(String(createError.message || ''))) throw createError;
    })().catch((e) => { mediaBucketReady = null; throw e; });
  }
  return mediaBucketReady;
}

function parseMultipart(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const contentType = String(req.headers['content-type'] || '');

    const match = contentType.match(
      /boundary=(?:"([^"]+)"|([^;]+))/i
    );

    if (!match) {
      return reject(
        Object.assign(
          new Error('Invalid multipart request.'),
          { status: 400 }
        )
      );
    }

    const boundaryValue = match[1] || match[2];
    const boundary = Buffer.from(`--${boundaryValue}`);

    const chunks = [];
    let size = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk) => {
      if (settled) return;

      size += chunk.length;

      if (size > maxBytes) {
        return fail(
          Object.assign(
            new Error('Image is too large. Maximum size is 10MB.'),
            { status: 413 }
          )
        );
      }

      chunks.push(chunk);
    });

    req.on('error', fail);

    req.on('end', () => {
      if (settled) return;

      try {
        const buffer = Buffer.concat(chunks);
        const parts = [];

        let cursor = 0;

        while (true) {
          const start = buffer.indexOf(boundary, cursor);

          if (start < 0) break;

          const next = buffer.indexOf(
            boundary,
            start + boundary.length
          );

          if (next < 0) break;

          let part = buffer.slice(
            start + boundary.length,
            next
          );

          // Remove CRLF before part
          if (
            part.length >= 2 &&
            part.subarray(0, 2).equals(
              Buffer.from('\r\n')
            )
          ) {
            part = part.subarray(2);
          }

          // Remove CRLF after content
          if (
            part.length >= 2 &&
            part.subarray(-2).equals(
              Buffer.from('\r\n')
            )
          ) {
            part = part.subarray(0, -2);
          }

          // Ignore terminating boundary
          if (
            part.length >= 2 &&
            part.subarray(0, 2).equals(
              Buffer.from('--')
            )
          ) {
            break;
          }

          const separator = Buffer.from(
            '\r\n\r\n'
          );

          const split = part.indexOf(separator);

          if (split < 0) {
            cursor = next;
            continue;
          }

          const headerText = part
            .slice(0, split)
            .toString('utf8');

          const content = part.slice(
            split + separator.length
          );

          const dispositionMatch =
            headerText.match(
              /Content-Disposition:\s*form-data;\s*([^\r\n]+)/i
            );

          const disposition =
            dispositionMatch?.[1] || '';

          const nameMatch =
            disposition.match(
              /name="([^"]+)"/i
            );

          const filenameMatch =
            disposition.match(
              /filename="([^"]*)"/i
            );

          const name =
            nameMatch?.[1] || '';

          const filename =
            filenameMatch?.[1] || '';

          const typeMatch =
            headerText.match(
              /Content-Type:\s*([^\r\n]+)/i
            );

          const type =
            typeMatch?.[1]?.trim() ||
            'application/octet-stream';

          if (name) {
            parts.push({
              name,
              filename,
              type,
              data: content,
            });
          }

          cursor = next;
        }

        settled = true;
        resolve(parts);
      } catch (e) {
        fail(e);
      }
    });
  });
}

function safeFileExtension(filename, contentType) {
  const ext = String(filename || '')
    .split('.')
    .pop()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');

  if (ext && ext.length <= 8) {
    return ext;
  }

  const byType = {
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'image/gif': 'gif',
    'image/svg+xml': 'svg',
    'image/avif': 'avif',
    'image/bmp': 'bmp',
    'image/x-icon': 'ico',
  };

  return byType[
    String(contentType || '').toLowerCase()
  ] || 'jpg';
}

async function uploadAdminImage(req, res) {
  try {
    await ensureMediaBucket();

    const parts = await parseMultipart(req);

    /*
     * Accept all normal admin image field names.
     * This makes the endpoint compatible with:
     * file / image / logo / banner
     */
    const imageFieldNames = new Set([
      'file',
      'image',
      'logo',
      'banner',
    ]);

    const file = parts.find(
      (p) =>
        imageFieldNames.has(
          String(p.name || '').toLowerCase()
        ) &&
        p.data &&
        p.data.length > 0
    );

    const folderPart = parts.find(
      (p) =>
        String(p.name || '').toLowerCase() ===
        'folder'
    );

    const folder =
      (
        folderPart?.data
          ?.toString('utf8')
          .trim() || 'general'
      )
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, '-')
        .slice(0, 40) || 'general';

    if (!file) {
      return error(
        res,
        400,
        'Image file is required.',
        'image_required'
      );
    }

    const contentType = String(
      file.type || ''
    ).toLowerCase();

    if (!contentType.startsWith('image/')) {
      return error(
        res,
        400,
        'Only image files are allowed.',
        'invalid_image_type'
      );
    }

    /*
     * Some FormData implementations may not provide
     * filename correctly. Extension will therefore
     * safely fall back to Content-Type.
     */
    const extension = safeFileExtension(
      file.filename,
      contentType
    );

    const objectPath =
      `${folder}/${Date.now()}-${crypto.randomUUID()}.${extension}`;

console.log('[MEDIA DEBUG]', {
  bucket: MEDIA_BUCKET,
  supabaseUrl: SUPABASE_URL,
  keyType: SUPABASE_ADMIN_KEY.startsWith('sb_secret_')
    ? 'supabase_secret'
    : 'legacy_service_role',
  path: objectPath,
  contentType,
  fileSize: file.data?.length,
});

   const {
  error: uploadError,
} = await supabaseStorage.storage
  .from(MEDIA_BUCKET)
      .upload(
        objectPath,
        file.data,
        {
          contentType,
          upsert: false,
          cacheControl: '31536000',
        }
      );

    if (uploadError) {
      throw uploadError;
    }

    const {
      data: publicUrlData,
    } =
   supabaseStorage.storage
  .from(MEDIA_BUCKET)
  .getPublicUrl(objectPath);

    return response(
      res,
      {
        url: publicUrlData.publicUrl,
        path: objectPath,
        bucket: MEDIA_BUCKET,
      },
      201
    );
  } catch (e) {
    console.error(
      '[ADMIN MEDIA UPLOAD ERROR]',
      e
    );

    return adminFail(
      res,
      e,
      'admin_image_upload_error'
    );
  }
}

/*
|--------------------------------------------------------------------------
| Authentication - Admin
|--------------------------------------------------------------------------
*/

async function auth(req, res, next) {
  try {
    const header = String(req.get('authorization') || '').trim();
    const match = header.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return error(res, 401, 'Authorization required.', 'auth_required');
    }

    const token = match[1].trim();
    if (!token) {
      return error(res, 401, 'Invalid or expired token.', 'auth_invalid');
    }

   const { data, error: authError } =
  await supabaseAuth.auth.getUser(token);

    if (authError || !data?.user) {
      return error(res, 401, 'Invalid or expired token.', 'auth_invalid');
    }

    req.user = {
      id: data.user.id,
      email: data.user.email || null,
      name: data.user.user_metadata?.name || null,
    };

    return next();
  } catch (e) {
    console.error('User auth error:', e.message);
    return error(res, 401, 'Invalid authentication.', 'auth_invalid');
  }
}

async function adminAuth(req, res, next) {
  return auth(req, res, () => {
    if (!getAdminEmails().length) {
      console.error('ADMIN_EMAILS is not configured.');
      return error(
        res,
        503,
        'Admin access is not configured on the server.',
        'admin_not_configured'
      );
    }

    if (!isAdminEmail(req.user?.email)) {
      return error(res, 403, 'Admin access required.', 'admin_forbidden');
    }

    return auditAdminRequest(req, res, next);
  });
}

/*
|--------------------------------------------------------------------------
| Audit logs (admin panel > Audit Logs)
|--------------------------------------------------------------------------
| Every admin change (POST / PATCH / PUT / DELETE under /api/admin) is written to
| `audit_logs` after the response is sent: who, what, which record, success or failure and,
| for updates, which fields changed (from -> to). Writing a log can never break a request.
*/

// path segment after /api/admin/  ->  [entity label, table]
const AUDIT_ENTITIES = {
  exams: ['exam', 'exams'],
  subjects: ['subject', 'subjects'],
  taxonomy: ['taxonomy node', 'taxonomy_nodes'],
  sets: ['set', 'sets'],
  questions: ['question', 'questions'],
  banners: ['banner', 'banners'],
  'subscription-plans': ['subscription plan', 'subscription_plans'],
  'market-products': ['market product', 'market_products'],
  'mode-rules': ['mode rule', 'mode_rules'],
  'app-config': ['app setting', 'app_config'],
  media: ['media upload', null],
  'site-controls': ['site controls', '__site_controls'],
  'draft-questions': ['draft question', 'draft_questions'],
  'question-buckets': ['question bucket', 'question_buckets'],
  notifications: ['notification', 'notifications'],
};

const AUDIT_SKIP_COLUMNS = new Set(['updated_at', 'created_at']);
const AUDIT_SECRET_KEY = /(secret|token|password|passwd|api[_-]?key|authorization)/i;

function auditTarget(req) {
  const parts = String(req.originalUrl || req.url || '').split('?')[0].split('/').filter(Boolean);
  // ['api','admin', segment, id?, sub?, subId?]
  let segment = parts[2] || '';
  let idIndex = 3;
  if (segment === 'mode-rules' && parts[3] === 'scoring-patterns') {
    return { label: 'score pattern', table: 'scoring_patterns', entityId: parts[4] ? decodeURIComponent(parts[4]) : null };
  }
  const known = AUDIT_ENTITIES[segment];
  if (segment === 'site-controls') return { label: known[0], table: known[1], entityId: 'site_controls', sub: null };
  const entityId = parts[idIndex] ? decodeURIComponent(parts[idIndex]) : null;
  const sub = parts[4] || null; // e.g. sets/:id/questions
  if (!known) return { label: segment.replace(/-/g, ' ') || 'record', table: null, entityId, sub };
  return { label: known[0], table: known[1], entityId, sub };
}

function auditClean(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return value.length > 300 ? `${value.slice(0, 300)}...` : value;
  if (typeof value !== 'object') return value;
  if (depth > 2) return '[object]';
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => auditClean(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = AUDIT_SECRET_KEY.test(k) ? '[hidden]' : auditClean(v, depth + 1);
  }
  return out;
}

async function auditFetchRow(table, id) {
  if (!table || !id) return null;
  if (table === '__site_controls') return readSiteControlRows();
  try {
    let { data } = await supabaseAdmin.from(table).select('*').eq('id', id).limit(1).maybeSingle();
    if (!data && table === 'exams') {
      ({ data } = await supabaseAdmin.from('exams').select('*').eq('code', id).limit(1).maybeSingle());
    }
    if (!data && table === 'app_config') {
      ({ data } = await supabaseAdmin.from('app_config').select('*').eq('key', id).limit(1).maybeSingle());
    }
    return data || null;
  } catch (_) {
    return null;
  }
}

function auditDiff(before, after) {
  const changes = {};
  if (!before || !after) return changes;
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (AUDIT_SKIP_COLUMNS.has(key)) continue;
    const a = JSON.stringify(before[key] ?? null);
    const b = JSON.stringify(after[key] ?? null);
    if (a !== b) {
      changes[key] = AUDIT_SECRET_KEY.test(key)
        ? { from: '[hidden]', to: '[hidden]' }
        : { from: auditClean(before[key] ?? null), to: auditClean(after[key] ?? null) };
    }
  }
  return changes;
}

function auditRowLabel(row) {
  if (!row) return '';
  const v = row.name ?? row.title ?? row.stem ?? row.key ?? row.code ?? row.question_id ?? '';
  const text = String(v).replace(/\s+/g, ' ').trim();
  return text.length > 70 ? `${text.slice(0, 70)}...` : text;
}

// Last failure while writing a log (shown on the Audit Logs page so problems are visible).
let auditLastWriteError = null;

async function auditInsert(row) {
  const { error: insertError } = await supabaseAdmin.from('audit_logs').insert(row);
  if (insertError) {
    auditLastWriteError = {
      message: insertError.message || String(insertError),
      code: insertError.code || null,
      hint: insertError.hint || null,
      at: now(),
    };
    console.error('[AUDIT LOG INSERT FAILED]', insertError.message || insertError);
    return false;
  }
  auditLastWriteError = null;
  return true;
}

async function auditAdminRequest(req, res, next) {
  try {
    const method = req.method;
    if (!['POST', 'PATCH', 'PUT', 'DELETE'].includes(method)) return next();

    const target = auditTarget(req);
    const started = Date.now();
    let captured = null;
    const origJson = res.json.bind(res);
    res.json = (body) => {
      captured = body;
      return origJson(body);
    };

    // the record as it was before the change (updates and deletes)
    const before = method === 'POST' ? null : await auditFetchRow(target.table, target.entityId);

    res.on('finish', async () => {
      try {
        const ok = res.statusCode < 400;
        let after = null;
        let entityId = target.entityId;
        if (ok && method !== 'DELETE') {
          if (method === 'POST' && !target.sub) {
            const payload = captured?.data || {};
            const made = Object.values(payload).find((v) => v && typeof v === 'object' && !Array.isArray(v) && v.id);
            entityId = made?.id || entityId;
          }
          entityId = res.locals?.auditEntityId || entityId;
          after = await auditFetchRow(target.table, entityId);
        }

        const changes = method === 'PATCH' ? auditDiff(before, after) : {};
        const label = auditRowLabel(after) || auditRowLabel(before);
        const verb = method === 'POST' ? 'Created' : method === 'DELETE' ? 'Deleted' : 'Updated';
        const action = method === 'POST' ? 'create' : method === 'DELETE' ? 'delete' : 'update';
        const changedNames = Object.keys(changes);
        const subText = target.sub ? ` (${target.sub.replace(/-/g, ' ')})` : '';
        let summary = `${ok ? verb : `Failed to ${verb.toLowerCase().replace(/d$/, '')}`} ${target.label}${label ? ` "${label}"` : ''}${subText}`;
        if (ok && changedNames.length) summary += ` - ${changedNames.slice(0, 6).join(', ')}${changedNames.length > 6 ? ` +${changedNames.length - 6} more` : ''}`;
        // A route can describe itself better (bulk draft actions etc.)
        const override = ok ? res.locals?.audit : null;
        if (override?.summary) summary = override.summary;
        if (override?.entityId !== undefined) entityId = override.entityId;

        const details = {};
        if (changedNames.length) details.changes = changes;
        if (method === 'POST' && after) details.after = auditClean(after);
        if (method === 'DELETE' && before) details.before = auditClean(before);

        await auditInsert({
          admin_id: req.user?.id || null,
          admin_email: req.user?.email || null,
          action: (ok && res.locals?.audit?.action) || (target.sub ? 'update' : action),
          method,
          entity_type: target.label,
          entity_id: entityId || null,
          summary,
          path: String(req.originalUrl || req.url || '').split('?')[0],
          status_code: res.statusCode,
          success: ok,
          error_message: ok ? null : String(captured?.message || captured?.error || '').slice(0, 500) || null,
          details: Object.keys(details).length ? details : null,
          ip: String(req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim() || null,
          user_agent: String(req.headers['user-agent'] || '').slice(0, 300) || null,
          duration_ms: Date.now() - started,
        });
      } catch (e) {
        auditLastWriteError = { message: e?.message || String(e), code: null, hint: null, at: now() };
        console.error('[AUDIT LOG WRITE FAILED]', e?.message || e);
      }
    });
  } catch (e) {
    console.error('[AUDIT LOG SETUP FAILED]', e?.message || e);
  }
  return next();
}

/*
|--------------------------------------------------------------------------
| Profile
|--------------------------------------------------------------------------
*/

async function getProfile(userId) {
  const { data, error: dbError } = await supabaseAdmin
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .maybeSingle();

  if (dbError) throw dbError;

  return data;
}

/*
|--------------------------------------------------------------------------
| Question Mapping
|--------------------------------------------------------------------------
*/

function mapQuestion(row, options = {}) {
  const {
    includeAnswer = false,
    userState = {},
    answerState = null,
    scoring = null,
  } = options;

  const question = {
    id: row.id,

    questionId: row.question_id,
    stem: row.stem,
    questionType: row.question_type,
    difficulty: row.difficulty,
    sourceYear: row.source_year,
    examName: row.exam_name,

    examId: row.exam_id,
    subjectId: row.subject_id,
    topicId: row.topic_id,

    options: row.options || {},
    explanation: row.explanation || null,

    imageUrl: row.image_url || null,
    hasImage: Boolean(row.has_image),

    isBookmarked: Boolean(userState.isBookmarked),
    markedForReview: Boolean(userState.markedForReview),
    inRevisionQueue: Boolean(userState.inRevisionQueue),

    sources: userState.sources || [],
  };

  // Never expose the correct answer while the session is active.
  if (includeAnswer) {
    question.correctOption = row.correct_option;

    // The app uses the persisted session_answers as the source of truth
    // after submission. Keep the scoring metadata together with the result.
    question.correctMarks = scoring ? scoring.correctMarks : null;
    question.negativeMarks = scoring ? Math.abs(scoring.wrongMarks) : null;
    question.skipMarks = scoring ? scoring.skipMarks : null;

    if (answerState) {
      question.isCorrect =
        answerState.is_correct === null ||
        answerState.is_correct === undefined
          ? null
          : Boolean(answerState.is_correct);
      question.marksAwarded = Number(answerState.marks || 0);
      question.answeredAt = answerState.answered_at || null;
    } else {
      question.isCorrect = null;
      question.marksAwarded = 0;
      question.answeredAt = null;
    }
  }

  return question;
}

/*
|--------------------------------------------------------------------------
| User Question State
|--------------------------------------------------------------------------
*/

async function getUserQuestionStates(userId, questionIds = []) {
  if (!questionIds.length) {
    return {};
  }

  const result = {};

  questionIds.forEach((id) => {
    result[id] = {
      isBookmarked: false,
      markedForReview: false,
      inRevisionQueue: false,
      sources: [],
    };
  });

  // The five lists are independent: they are read together (one round trip
  // instead of five) and applied below in the same order as before.
  const [
    { data: bookmarks, error: bookmarkError },
    { data: marks, error: marksError },
    { data: revisionQuestions, error: revisionError },
    { data: wrongQuestions, error: wrongError },
    { data: weakTopics, error: weakError },
  ] = await Promise.all([
    supabaseAdmin
      .from('bookmarks')
      .select('question_id')
      .eq('user_id', userId)
      .in('question_id', questionIds),

    supabaseAdmin
      .from('revision_marks')
      .select('question_id, marked')
      .eq('user_id', userId)
      .eq('marked', true)
      .in('question_id', questionIds),

    supabaseAdmin
      .from('revision_questions')
      .select('question_id, source')
      .eq('user_id', userId)
      .in('question_id', questionIds),

    supabaseAdmin
      .from('wrong_questions')
      .select('question_id')
      .eq('user_id', userId)
      .in('question_id', questionIds),

    supabaseAdmin
      .from('weak_topics')
      .select('question_id')
      .eq('user_id', userId)
      .in('question_id', questionIds),
  ]);

  if (bookmarkError) throw bookmarkError;

  for (const row of bookmarks || []) {
    if (result[row.question_id]) {
      result[row.question_id].isBookmarked = true;
      result[row.question_id].sources.push('bookmarks');
    }
  }

  if (marksError) throw marksError;

  for (const row of marks || []) {
    if (result[row.question_id]) {
      result[row.question_id].markedForReview = true;
      result[row.question_id].inRevisionQueue = true;
      result[row.question_id].sources.push('manual');
    }
  }

  if (revisionError) throw revisionError;

  for (const row of revisionQuestions || []) {
    if (!result[row.question_id]) continue;

    result[row.question_id].inRevisionQueue = true;

    if (row.source && !result[row.question_id].sources.includes(row.source)) {
      result[row.question_id].sources.push(row.source);
    }
  }

  if (wrongError) throw wrongError;

  for (const row of wrongQuestions || []) {
    if (result[row.question_id]) {
      result[row.question_id].sources.push('wrong');
    }
  }

  if (weakError) throw weakError;

  for (const row of weakTopics || []) {
    if (row.question_id && result[row.question_id]) {
      result[row.question_id].sources.push('weak_topics');
    }
  }

  for (const key of Object.keys(result)) {
    result[key].sources = [
      ...new Set(result[key].sources),
    ];
  }

  return result;
}

/*
|--------------------------------------------------------------------------
| Revision Summary
|--------------------------------------------------------------------------
*/

async function revisionSummary(userId) {
  const [
    wrongResult,
    bookmarkResult,
    weakResult,
    manualResult,
  ] = await Promise.all([
    supabaseAdmin
      .from('wrong_questions')
      .select('question_id')
      .eq('user_id', userId),

    supabaseAdmin
      .from('bookmarks')
      .select('question_id')
      .eq('user_id', userId),

    supabaseAdmin
      .from('weak_topics')
      .select('question_id, topic_id')
      .eq('user_id', userId),

    supabaseAdmin
      .from('revision_marks')
      .select('question_id')
      .eq('user_id', userId)
      .eq('marked', true),
  ]);

  if (wrongResult.error) throw wrongResult.error;
  if (bookmarkResult.error) throw bookmarkResult.error;
  if (weakResult.error) throw weakResult.error;
  if (manualResult.error) throw manualResult.error;

  const wrong = new Set(
    (wrongResult.data || []).map((x) => x.question_id)
  );

  const bookmarks = new Set(
    (bookmarkResult.data || []).map((x) => x.question_id)
  );

  const weak = new Set(
    (weakResult.data || [])
      .filter((x) => x.question_id)
      .map((x) => x.question_id)
  );

  const manual = new Set(
    (manualResult.data || []).map((x) => x.question_id)
  );

  const total = new Set([
    ...wrong,
    ...bookmarks,
    ...weak,
    ...manual,
  ]);

  return {
    wrongQuestions: wrong.size,
    bookmarks: bookmarks.size,
    weakTopics: weak.size,
    manualRevisionMarks: manual.size,
    total: total.size,
  };
}

/*
|--------------------------------------------------------------------------
| Revision Queue
|--------------------------------------------------------------------------
*/

async function queueFor(userId, sources) {
  const wanted = new Set();

  const normalized = Array.isArray(sources) && sources.length
    ? sources
    : ['wrong'];

  if (
    normalized.includes('wrong') ||
    normalized.includes('mixed')
  ) {
    const { data, error: dbError } = await supabaseAdmin
      .from('wrong_questions')
      .select('question_id')
      .eq('user_id', userId);

    if (dbError) throw dbError;

    for (const row of data || []) {
      wanted.add(row.question_id);
    }
  }

  if (
    normalized.includes('bookmarks') ||
    normalized.includes('mixed')
  ) {
    const { data, error: dbError } = await supabaseAdmin
      .from('bookmarks')
      .select('question_id')
      .eq('user_id', userId);

    if (dbError) throw dbError;

    for (const row of data || []) {
      wanted.add(row.question_id);
    }
  }

  if (
    normalized.includes('weak_topics') ||
    normalized.includes('mixed')
  ) {
    const { data, error: dbError } = await supabaseAdmin
      .from('weak_topics')
      .select('question_id')
      .eq('user_id', userId)
      .not('question_id', 'is', null);

    if (dbError) throw dbError;

    for (const row of data || []) {
      if (row.question_id) wanted.add(row.question_id);
    }
  }

  if (
    normalized.includes('manual') ||
    normalized.includes('mixed')
  ) {
    const { data, error: dbError } = await supabaseAdmin
      .from('revision_marks')
      .select('question_id')
      .eq('user_id', userId)
      .eq('marked', true);

    if (dbError) throw dbError;

    for (const row of data || []) {
      wanted.add(row.question_id);
    }
  }

  if (!wanted.size) {
    return [];
  }

  const ids = [...wanted];

  const { data: questions, error: questionError } =
    await supabaseAdmin
      .from('questions')
      .select('*')
      .in('id', ids);

  if (questionError) throw questionError;

  const states = await getUserQuestionStates(userId, ids);

  return (questions || []).map((question) =>
    mapQuestion(question, {
      includeAnswer: false,
      userState: states[question.id],
    })
  );
}

/*
|--------------------------------------------------------------------------
| Session Mapping
|--------------------------------------------------------------------------
*/

/*
|--------------------------------------------------------------------------
| Scoring patterns (admin "Mode rules" > Score patterns)
|--------------------------------------------------------------------------
| A pattern = marks per right answer, per wrong answer (negative) and per
| skipped question. A session stores a copy of the marks it was started with,
| so editing a pattern later never changes old results.
| A session without a pattern has no marks: only accuracy is shown.
*/

function mapScoringPattern(row) {
  return {
    id: row.id,
    name: row.name,
    description: row.description || '',
    correctMarks: Number(row.correct_marks ?? 1),
    wrongMarks: -Math.abs(Number(row.wrong_marks ?? 0)),
    skipMarks: Number(row.skip_marks ?? 0),
    isActive: Boolean(row.is_active),
    displayOrder: Number(row.display_order || 0),
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}

/**
 * The app's "Scoring Pattern" drop-down: one entry per active exam that has a score pattern.
 * `name` is the exam name, the marks are the exam's pattern, `isHighlighted` is the exam's
 * "highlight this exam scoring pattern" flag (starred + listed first in the app).
 */
async function listExamScoringEntries() {
  const { data: exams, error: examError } = await supabaseAdmin
    .from('exams')
    .select('id,name,code,display_order,is_scoring_highlighted,scoring_pattern_id')
    .eq('is_active', true)
    .not('scoring_pattern_id', 'is', null);
  if (examError) throw examError;

  const ids = [...new Set((exams || []).map((e) => e.scoring_pattern_id))];
  if (!ids.length) return [];

  const { data: pats, error: patError } = await supabaseAdmin
    .from('scoring_patterns')
    .select('*')
    .eq('is_active', true)
    .in('id', ids);
  if (patError) throw patError;

  const byId = new Map((pats || []).map((p) => [p.id, p]));
  return (exams || [])
    .filter((e) => byId.has(e.scoring_pattern_id))
    .sort((a, b) =>
      Number(Boolean(b.is_scoring_highlighted)) - Number(Boolean(a.is_scoring_highlighted)) ||
      Number(a.display_order || 0) - Number(b.display_order || 0) ||
      String(a.name || '').localeCompare(String(b.name || ''))
    )
    .map((e) => {
      const p = mapScoringPattern(byId.get(e.scoring_pattern_id));
      return {
        id: p.id,                 // score pattern id (this is what a session stores)
        patternName: p.name,
        name: e.name,             // shown in the app: the exam name
        examId: e.id,
        examName: e.name,
        description: p.description,
        correctMarks: p.correctMarks,
        wrongMarks: p.wrongMarks,
        skipMarks: p.skipMarks,
        isHighlighted: Boolean(e.is_scoring_highlighted),
      };
    });
}

/** Marks stored on a session row, or null when the session has no scoring. */
function sessionScoring(session) {
  if (!session || session.correct_marks === null || session.correct_marks === undefined) {
    return null;
  }
  return {
    patternId: session.scoring_pattern_id || null,
    name: session.scoring_name || null,
    correctMarks: Number(session.correct_marks),
    wrongMarks: -Math.abs(Number(session.wrong_marks || 0)),
    skipMarks: Number(session.skip_marks || 0),
  };
}

/** Pattern for a new session: the chosen pattern id, else the exam's own pattern, else none. */
async function resolveScoringForSession(body, setId) {
  let patternId = optionalText(
    bodyValue(body || {}, 'scoringPatternId', 'scoring_pattern_id', (body || {}).scoringPreset)
  );

  // The app sends 'none' when the user chose "No scoring": do not fall back to the exam's pattern.
  if (patternId && patternId.toLowerCase() === 'none') return null;

  if (!patternId) {
    let examId = optionalText(bodyValue(body || {}, 'examId', 'exam_id'));
    if (!examId && setId) {
      const { data: set } = await supabaseAdmin
        .from('sets')
        .select('exam_id')
        .eq('id', setId)
        .maybeSingle();
      examId = set?.exam_id || null;
    }
    if (examId) {
      const { data: exam } = await supabaseAdmin
        .from('exams')
        .select('scoring_pattern_id')
        .eq('id', examId)
        .maybeSingle();
      patternId = exam?.scoring_pattern_id || null;
    }
  }

  if (!patternId) return null;

  const { data: row, error: dbError } = await supabaseAdmin
    .from('scoring_patterns')
    .select('*')
    .eq('id', patternId)
    .eq('is_active', true)
    .maybeSingle();

  if (dbError) throw dbError;
  return row || null;
}

// `preloaded` (optional): { session, sessionQuestions } rows the caller has
// just read or written (submit), so they are not read a second time.
async function loadSession(sessionId, userId, preloaded = {}) {
  // The session and its questions are read together (one round trip, not two).
  const [sessionRead, questionsRead] = await Promise.all([
    preloaded.session
      ? { data: preloaded.session, error: null }
      : supabaseAdmin
          .from('sessions')
          .select('*')
          .eq('id', sessionId)
          .eq('user_id', userId)
          .maybeSingle(),

    preloaded.sessionQuestions
      ? { data: preloaded.sessionQuestions, error: null }
      : supabaseAdmin
          .from('session_questions')
          .select(`
            *,
            question:questions(*)
          `)
          .eq('session_id', sessionId)
          .order('position', { ascending: true }),
  ]);

  const { data: session, error: sessionError } = sessionRead;

  if (sessionError) throw sessionError;

  if (!session) {
    return null;
  }

  const { data: sessionQuestions, error: questionsError } = questionsRead;

  if (questionsError) throw questionsError;

  const questionIds = (sessionQuestions || []).map(
    (x) => x.question_id
  );

  const includeAnswer =
    session.status === 'COMPLETED' ||
    session.is_submitted === true;

  // The user's saved flags and the stored answers are read together.
  const [states, answersRead] = await Promise.all([
    getUserQuestionStates(
      userId,
      questionIds
    ),

    includeAnswer && questionIds.length
      ? supabaseAdmin
          .from('session_answers')
          .select('question_id,answer,is_correct,marks,answered_at')
          .eq('session_id', sessionId)
          .in('question_id', questionIds)
      : { data: [], error: null },
  ]);

  // Answers are stored separately from session_questions. Joining them here
  // is what makes result/review pages show the real correctness and marks.
  const answerMap = {};
  if (answersRead.error) throw answersRead.error;

  for (const answer of answersRead.data || []) {
    answerMap[answer.question_id] = answer;
  }

  const questions = (sessionQuestions || []).map((row) => ({
    ...mapQuestion(row.question, {
      includeAnswer,
      userState: states[row.question_id],
      answerState: answerMap[row.question_id] || null,
      scoring: sessionScoring(session),
    }),

    id: row.question.id,
    position: row.position,

    userAnswer:
      row.user_answer !== null && row.user_answer !== undefined
        ? row.user_answer
        : answerMap[row.question_id]?.answer ?? null,
    markedForReview: Boolean(row.marked_for_review),
    isBookmarked: Boolean(row.is_bookmarked),
    inRevisionQueue: Boolean(row.in_revision_queue),

    timeSpent: row.time_spent || 0,
  }));

  return {
    id: session.id,
    mode: session.mode,
    setId: session.set_id,
    setName: session.set_name,
    sessionType: session.session_type,

    status: session.status,

    startedAt: session.started_at,
    submittedAt: session.submitted_at,
    lastActivityAt: session.last_activity_at,

    durationSeconds: session.duration_seconds,
    timeSpent: session.time_spent,

    totalQuestions: session.total_questions,
    answeredQuestions: session.answered_questions,

    isSubmitted: session.is_submitted,

    scoringPatternId: session.scoring_pattern_id || null,
    scoring: sessionScoring(session),

    result:
      session.score !== null || session.is_submitted === true
        ? {
            score: session.score ?? null,
            maxScore: session.max_score ?? null,
            percentage: Number(session.percentage || 0),
            totalQuestions: session.total_questions,
            totalCorrect: session.total_correct || 0,
            totalWrong: session.total_wrong || 0,
            totalUnanswered: session.total_unanswered || 0,
          }
        : null,

    questions,
  };
}

/*
|--------------------------------------------------------------------------
| History
|--------------------------------------------------------------------------
*/

function historyFromSession(s) {
  return {
    id: s.id,
    setId: s.set_id,
    setName: s.set_name,
    sessionType: s.session_type,
    mode: s.mode,
    status: s.status,

    startedAt: s.started_at,
    submittedAt: s.submitted_at || null,
    lastActivityAt:
      s.last_activity_at ||
      s.submitted_at ||
      s.started_at,

    durationSeconds: s.duration_seconds,
    timeSpent: s.time_spent || 0,

    totalQuestions: s.total_questions,
    answeredQuestions: s.answered_questions,

    score: s.score ?? null,
    maxScore: s.max_score ?? null,
    scoringName: s.scoring_name || null,
    percentage:
      s.percentage !== null
        ? Number(s.percentage)
        : null,
  };
}

/*
|--------------------------------------------------------------------------
| Create Session
|--------------------------------------------------------------------------
*/

async function makeSession(
  userId,
  questionIds,
  mode = 'practice',
  sessionType = 'set_based',
  body = {}
) {
  const uniqueQuestionIds = [
    ...new Set(questionIds),
  ];

  if (!uniqueQuestionIds.length) {
    throw new Error('No questions available.');
  }

  const { data: questions, error: questionError } =
    await supabaseAdmin
      .from('questions')
      .select('*')
      .in('id', uniqueQuestionIds);

  if (questionError) throw questionError;

  if (!questions?.length) {
    throw new Error('No valid questions found.');
  }

  const questionMap = new Map(
    questions.map((q) => [q.id, q])
  );

  const orderedQuestions = uniqueQuestionIds
    .map((qid) => questionMap.get(qid))
    .filter(Boolean);

  const setId = body.setId || null;

  let setName = null;

  if (setId) {
    const { data: set, error: setError } =
      await supabaseAdmin
        .from('sets')
        .select('id, name')
        .eq('id', setId)
        .maybeSingle();

    if (setError) throw setError;

    setName = set?.name || null;
  }

  if (!setName) {
    setName =
      mode === 'review'
        ? 'Revision queue'
        : 'Practice session';
  }

  const durationSeconds = Math.max(
    0,
    number(body.durationSeconds, 1800)
  );

  const scoringRow = await resolveScoringForSession(body, setId);

  const { data: session, error: sessionError } =
    await supabaseAdmin
      .from('sessions')
      .insert({
        user_id: userId,

        mode,
        set_id: setId,
        set_name: setName,

        session_type: sessionType,
        status: 'IN_PROGRESS',

        started_at: now(),
        last_activity_at: now(),

        duration_seconds: durationSeconds,

        scoring_pattern_id: scoringRow ? scoringRow.id : null,
        scoring_name: scoringRow ? scoringRow.name : null,
        correct_marks: scoringRow ? Number(scoringRow.correct_marks) : null,
        wrong_marks: scoringRow ? -Math.abs(Number(scoringRow.wrong_marks || 0)) : null,
        skip_marks: scoringRow ? Number(scoringRow.skip_marks || 0) : null,

        total_questions: orderedQuestions.length,
        answered_questions: 0,

        is_submitted: false,
      })
      .select('*')
      .single();

  if (sessionError) throw sessionError;

  const sessionRows = orderedQuestions.map(
    (question, index) => ({
      session_id: session.id,
      question_id: question.id,
      position: index + 1,
      user_answer: null,
      marked_for_review: false,
      is_bookmarked: false,
      in_revision_queue: false,
      time_spent: 0,
    })
  );

  const { error: insertQuestionsError } =
    await supabaseAdmin
      .from('session_questions')
      .insert(sessionRows);

  if (insertQuestionsError) {
    await supabaseAdmin
      .from('sessions')
      .delete()
      .eq('id', session.id);

    throw insertQuestionsError;
  }

  return loadSession(session.id, userId);
}

/*
|--------------------------------------------------------------------------
| Answer
|--------------------------------------------------------------------------
*/

async function resolveQuestionId(value) {
  const input = String(value || '').trim();
  if (!input) return null;

  const byPublicId = await supabaseAdmin
    .from('questions')
    .select('id, question_id')
    .eq('question_id', input)
    .limit(1)
    .maybeSingle();

  if (byPublicId.error) throw byPublicId.error;
  if (byPublicId.data) return byPublicId.data;

  const byUuid = await supabaseAdmin
    .from('questions')
    .select('id, question_id')
    .eq('id', input)
    .limit(1)
    .maybeSingle();

  if (byUuid.error) throw byUuid.error;
  return byUuid.data || null;
}

async function applyAnswer(
  sessionId,
  userId,
  body
) {
  if (!body?.questionId) {
    throw new Error('questionId is required.');
  }

  // Accept both the public question_id and internal UUID.
  const question = await resolveQuestionId(body.questionId);

  if (!question) {
    throw new Error('Unknown questionId.');
  }

  const { data: sessionQuestion, error: sessionQuestionError } =
    await supabaseAdmin
      .from('session_questions')
      .select('*')
      .eq('session_id', sessionId)
      .eq('question_id', question.id)
      .maybeSingle();

  if (sessionQuestionError) throw sessionQuestionError;

  if (!sessionQuestion) {
    throw new Error(
      'Question does not belong to this session.'
    );
  }

  const update = {};

  if (
    Object.prototype.hasOwnProperty.call(
      body,
      'answer'
    )
  ) {
    update.user_answer = body.answer;
  }

  if (
    Object.prototype.hasOwnProperty.call(
      body,
      'markedForReview'
    )
  ) {
    update.marked_for_review =
      body.markedForReview === true;

    const { error } = await supabaseAdmin
      .from('revision_marks')
      .upsert(
        {
          user_id: userId,
          question_id: question.id,
          marked: body.markedForReview === true,
          updated_at: now(),
        },
        {
          onConflict: 'user_id,question_id',
        }
      );

    if (error) throw error;

    if (body.markedForReview === true) {
      await supabaseAdmin
        .from('revision_questions')
        .upsert(
          {
            user_id: userId,
            question_id: question.id,
            source: 'manual',
          },
          {
            onConflict:
              'user_id,question_id,source',
          }
        );
    }
  }

  const bookmarkValue =
    Object.prototype.hasOwnProperty.call(
      body,
      'bookmarked'
    )
      ? body.bookmarked
      : body.bookmark;

  if (bookmarkValue !== undefined) {
    update.is_bookmarked =
      bookmarkValue === true;

    if (bookmarkValue === true) {
      const { error } = await supabaseAdmin
        .from('bookmarks')
        .upsert(
          {
            user_id: userId,
            question_id: question.id,
          },
          {
            onConflict: 'user_id,question_id',
          }
        );

      if (error) throw error;
    } else {
      const { error } = await supabaseAdmin
        .from('bookmarks')
        .delete()
        .eq('user_id', userId)
        .eq('question_id', question.id);

      if (error) throw error;
    }
  }

  if (
    Object.prototype.hasOwnProperty.call(
      body,
      'inRevisionQueue'
    )
  ) {
    update.in_revision_queue =
      body.inRevisionQueue === true;
  }

  if (typeof body.timeSpent === 'number') {
    update.time_spent = Math.max(
      0,
      Math.floor(body.timeSpent)
    );
  }

  if (Object.keys(update).length > 0) {
    const { error: updateError } =
      await supabaseAdmin
        .from('session_questions')
        .update(update)
        .eq('id', sessionQuestion.id);

    if (updateError) throw updateError;
  }

  /*
   * Keep session answer table synchronized.
   */
  if (
    Object.prototype.hasOwnProperty.call(
      body,
      'answer'
    )
  ) {
    const { data: questionFull, error: qError } =
      await supabaseAdmin
        .from('questions')
        .select('correct_option')
        .eq('id', question.id)
        .single();

    if (qError) throw qError;

    const answer = body.answer;
    const isCorrect =
      answer != null &&
      answer === questionFull.correct_option;

    const { data: sessRow, error: sessRowError } =
      await supabaseAdmin
        .from('sessions')
        .select('correct_marks,wrong_marks,skip_marks')
        .eq('id', sessionId)
        .maybeSingle();

    if (sessRowError) throw sessRowError;

    const sc = sessionScoring(sessRow);
    const marks = !sc
      ? 0
      : answer == null
        ? sc.skipMarks
        : isCorrect
          ? sc.correctMarks
          : sc.wrongMarks;

    const { error: answerError } =
      await supabaseAdmin
        .from('session_answers')
        .upsert(
          {
            session_id: sessionId,
            question_id: question.id,
            answer: answer,
            is_correct:
              answer == null ? null : isCorrect,
            marks,
            answered_at: now(),
          },
          {
            onConflict:
              'session_id,question_id',
          }
        );

    if (answerError) throw answerError;
  }

  const { count: answeredCount, error: countError } =
    await supabaseAdmin
      .from('session_questions')
      .select('*', {
        count: 'exact',
        head: true,
      })
      .eq('session_id', sessionId)
      .not('user_answer', 'is', null);

  if (countError) throw countError;

  const { error: sessionUpdateError } =
    await supabaseAdmin
      .from('sessions')
      .update({
        answered_questions: answeredCount || 0,
        last_activity_at: now(),
      })
      .eq('id', sessionId)
      .eq('user_id', userId);

  if (sessionUpdateError) throw sessionUpdateError;

  return loadSession(sessionId, userId);
}

/*
|--------------------------------------------------------------------------
| Submit Session
|--------------------------------------------------------------------------
*/

// Wrong answers of a submitted session go to the revision list (wrong_questions):
// a question seen before gets attempt_count + 1, a new one is added with 1.
// One read and one write per kind for the whole session (it used to be two
// queries one after another for every wrong question).
async function saveWrongQuestions(userId, questionIds) {
  const ids = [...new Set((questionIds || []).filter(Boolean))];

  if (!ids.length) return;

  const { data: existing, error: lookupError } = await supabaseAdmin
    .from('wrong_questions')
    .select('id, question_id, attempt_count')
    .eq('user_id', userId)
    .in('question_id', ids);

  if (lookupError) throw lookupError;

  const at = now();
  const found = new Set();
  const writes = [];

  for (const row of existing || []) {
    // Same as before: one row per question is counted up.
    if (found.has(row.question_id)) continue;
    found.add(row.question_id);

    writes.push(
      supabaseAdmin
        .from('wrong_questions')
        .update({
          attempt_count: Number(row.attempt_count || 0) + 1,
          last_wrong_at: at,
        })
        .eq('id', row.id)
    );
  }

  const fresh = ids
    .filter((id) => !found.has(id))
    .map((id) => ({
      user_id: userId,
      question_id: id,
      attempt_count: 1,
      last_wrong_at: at,
    }));

  if (fresh.length) {
    writes.push(
      supabaseAdmin
        .from('wrong_questions')
        .insert(fresh)
    );
  }

  const results = await Promise.all(writes);

  for (const { error: writeError } of results) {
    if (writeError) throw writeError;
  }
}

// Scores a session and returns it with every answer revealed (null when the
// session is not this user's). Database work is done in a few round trips
// that run side by side, instead of one query per question.
async function submitSession(sessionId, userId) {
  // The session and its questions (full rows: the answer sent back needs them).
  const [sessionRead, rowsRead] = await Promise.all([
    supabaseAdmin
      .from('sessions')
      .select('*')
      .eq('id', sessionId)
      .eq('user_id', userId)
      .maybeSingle(),

    supabaseAdmin
      .from('session_questions')
      .select(`
        *,
        question:questions(*)
      `)
      .eq('session_id', sessionId)
      .order('position', {
        ascending: true,
      }),
  ]);

  const { data: session, error: sessionError } = sessionRead;

  if (sessionError) throw sessionError;

  if (!session) return null;

  const { data: rows, error: rowsError } = rowsRead;

  if (rowsError) throw rowsError;

  if (session.is_submitted) {
    return loadSession(sessionId, userId, {
      session,
      sessionQuestions: rows || [],
    });
  }

  const sc = sessionScoring(session);
  const answeredAt = now();

  let correct = 0;
  let wrong = 0;
  let unanswered = 0;
  let timeSpent = 0;

  const wrongIds = [];
  const answerRows = new Map();

  for (const row of rows || []) {
    timeSpent += Number(row.time_spent || 0);

    if (row.user_answer == null) {
      unanswered++;
      continue;
    }

    const isCorrect =
      row.user_answer ===
      row.question.correct_option;

    if (isCorrect) {
      correct++;
    } else {
      wrong++;
      wrongIds.push(row.question_id);
    }

    // Final answers / marks (one row per question).
    answerRows.set(row.question_id, {
      session_id: sessionId,
      question_id: row.question_id,
      answer: row.user_answer,
      is_correct: isCorrect,
      marks: sc ? (isCorrect ? sc.correctMarks : sc.wrongMarks) : 0,
      answered_at: answeredAt,
    });
  }

  const total = rows?.length || 0;

  // With a scoring pattern: marks (right x correct + wrong x negative + skipped x skip).
  // Without one there are no marks, only accuracy.
  const round2 = (n) => Math.round(n * 100) / 100;
  const score = sc
    ? round2(correct * sc.correctMarks + wrong * sc.wrongMarks + unanswered * sc.skipMarks)
    : null;
  const maxScore = sc ? round2(total * sc.correctMarks) : null;

  const percentage =
    total > 0
      ? sc && maxScore > 0
        ? Math.max(0, Math.round((score / maxScore) * 10000) / 100)
        : Math.round((correct / total) * 100)
      : 0;

  /*
   * Session result, final answers and the revision list are saved together.
   */
  const [updated, savedAnswers] = await Promise.all([
    supabaseAdmin
      .from('sessions')
      .update({
        status: 'COMPLETED',
        is_submitted: true,

        submitted_at: now(),
        last_activity_at: now(),

        answered_questions:
          correct + wrong,

        time_spent: timeSpent,

        score,
        max_score: maxScore,
        percentage,

        total_correct: correct,
        total_wrong: wrong,
        total_unanswered: unanswered,
      })
      .eq('id', sessionId)
      .eq('user_id', userId)
      .select('*')
      .maybeSingle(),

    answerRows.size
      ? supabaseAdmin
          .from('session_answers')
          .upsert([...answerRows.values()], {
            onConflict:
              'session_id,question_id',
          })
      : { error: null },

    saveWrongQuestions(userId, wrongIds),
  ]);

  if (updated.error) throw updated.error;
  if (savedAnswers.error) throw savedAnswers.error;

  return loadSession(sessionId, userId, {
    session: updated.data || null,
    sessionQuestions: rows || [],
  });
}

// Removes unfinished sessions together with their questions and the answers
// saved in them (Ongoing Tests page: Dismiss / Dismiss all). The session rows
// are deleted first: with ON DELETE CASCADE that one statement removes
// everything at once. If the question rows block it (no cascade), they are
// removed first and the sessions after them.
async function deleteUnfinishedSessions(sessionIds, userId) {
  const ids = [...new Set((sessionIds || []).filter(Boolean))];

  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);

    const dropSessions = () =>
      supabaseAdmin
        .from('sessions')
        .delete()
        .in('id', chunk)
        .eq('user_id', userId);

    const dropRows = async () => {
      const { error: answersError } = await supabaseAdmin
        .from('session_answers')
        .delete()
        .in('session_id', chunk);

      if (answersError) throw answersError;

      const { error: questionsError } = await supabaseAdmin
        .from('session_questions')
        .delete()
        .in('session_id', chunk);

      if (questionsError) throw questionsError;
    };

    let { error: deleteError } = await dropSessions();

    if (deleteError && deleteError.code === '23503') {
      await dropRows();
      ({ error: deleteError } = await dropSessions());
    } else if (!deleteError) {
      // Without a foreign key the rows would stay behind: remove them too.
      await dropRows();
    }

    if (deleteError) throw deleteError;
  }
}

async function deleteUnfinishedSession(sessionId, userId) {
  return deleteUnfinishedSessions([sessionId], userId);
}

// Before v26 the resume route put submitted tests back to IN_PROGRESS, so a
// finished test could come back as "Ongoing" on the Hub. Such a test still has
// its submitted_at and its result: it is a finished test and goes back to
// COMPLETED (never deleted, the result stays in the history).
function reopenedAfterSubmit(row) {
  return (
    !!row &&
    row.status === 'IN_PROGRESS' &&
    row.is_submitted !== true &&
    !!row.submitted_at
  );
}

async function restoreSubmittedSessions(sessionIds, userId) {
  const ids = [...new Set((sessionIds || []).filter(Boolean))];

  if (!ids.length) return;

  const { error: updateError } = await supabaseAdmin
    .from('sessions')
    .update({
      status: 'COMPLETED',
      is_submitted: true,
    })
    .in('id', ids)
    .eq('user_id', userId);

  if (updateError) throw updateError;
}

/*
|--------------------------------------------------------------------------
| HEALTH
|--------------------------------------------------------------------------
*/

app.get('/health', async (req, res) => {
  try {
    const { error: dbError } = await supabaseAdmin
      .from('app_config')
      .select('key')
      .limit(1);

    if (dbError) {
      return res.status(503).json({
        status: 'error',
        service: 'pyq-pulse-express',
        database: 'unavailable',
        time: now(),
      });
    }

    return res.json({
      status: 'ok',
      service: 'pyq-pulse-express',
      database: 'connected',
      time: now(),
      authProvider: 'supabase',
      storageProvider: 'supabase',
    });
  } catch (e) {
    return res.status(503).json({
      status: 'error',
      service: 'pyq-pulse-express',
      database: 'unavailable',
      time: now(),
    });
  }
});

/*
|--------------------------------------------------------------------------
| AUTH
|--------------------------------------------------------------------------
*/

app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return error(res, 400, 'Email and password are required.', 'auth_missing_fields');
    }
    const { data, error: authError } =
      await supabaseAdmin.auth.signInWithPassword({ email, password });
    if (authError || !data?.session || !data?.user) {
      return error(res, 401, authError?.message || 'Login failed.', 'auth_failed');
    }
    const profile = await getProfile(data.user.id);
    const isAdmin = getAdminEmails().length > 0 && isAdminEmail(data.user.email);
    return response(res, {
      user: {
        id: data.user.id,
        email: data.user.email,
        name: profile?.name || data.user.user_metadata?.name || null,
        avatarUrl: profile?.avatar_url || null,
        isAdmin,
      },
      accessToken: data.session.access_token,
      refreshToken: data.session.refresh_token,
      expiresAt: data.session.expires_at || null,
      expiresIn: data.session.expires_in || null,
    });
  } catch (e) {
    console.error(e);
    return error(res, 500, e.message, 'auth_login_error');
  }
});

app.post('/auth/refresh', async (req, res) => {
  try {
    const refreshToken = String(req.body?.refreshToken || '').trim();
    if (!refreshToken) {
      return error(res, 400, 'Refresh token is required.', 'auth_refresh_missing');
    }
    const { data, error: authError } =
      await supabaseAdmin.auth.refreshSession({ refresh_token: refreshToken });
    if (authError || !data?.session || !data?.user) {
      return error(res, 401, authError?.message || 'Session refresh failed.', 'auth_refresh_failed');
    }
    const profile = await getProfile(data.user.id);
    return response(res, {
      user: {
        id: data.user.id,
        email: data.user.email,
        name: profile?.name || data.user.user_metadata?.name || null,
        avatarUrl: profile?.avatar_url || null,
        isAdmin: getAdminEmails().length > 0 && isAdminEmail(data.user.email),
      },
      accessToken: data.session.access_token,
      refreshToken: data.session.refresh_token,
      expiresAt: data.session.expires_at || null,
      expiresIn: data.session.expires_in || null,
    });
  } catch (e) {
    console.error('Auth refresh error:', e);
    return error(res, 401, e.message || 'Session refresh failed.', 'auth_refresh_error');
  }
});

app.post('/auth/signup', async (req, res) => {
  try {
    const { email, password, name, mobile } = req.body || {};
    if (!email || !password) {
      return error(res, 400, 'Email and password are required.', 'auth_missing_fields');
    }
    const cleanMobile = String(mobile || '').replace(/\D/g, '').slice(-10) || null;
    const { data, error: authError } = await supabaseAdmin.auth.signUp({
      email,
      password,
      options: { data: { name: name || null, mobile: cleanMobile } },
    });
    if (authError) {
      return error(res, 400, authError.message, 'auth_signup_failed');
    }
    return response(res, {
      user: data.user ? {
        id: data.user.id,
        email: data.user.email,
        name: data.user.user_metadata?.name || null,
      } : null,
      accessToken: data.session?.access_token || null,
      refreshToken: data.session?.refresh_token || null,
      requiresEmailConfirmation: Boolean(data.user && !data.session),
    });
  } catch (e) {
    console.error(e);
    return error(res, 500, e.message, 'auth_signup_error');
  }
});

// Sign up email code: the 6-digit {{ .Token }} from the "Confirm signup" email.
// Returns the same shape as /auth/login so the app is signed in at once.
app.post('/auth/verify-otp', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim();
    const token = String(req.body?.token || '').replace(/\s/g, '');
    const type = ['signup', 'email', 'recovery', 'magiclink'].includes(req.body?.type) ? req.body.type : 'signup';
    if (!email || !/^\d{6,10}$/.test(token)) {
      return error(res, 400, 'Enter the code from your email.', 'auth_missing_fields');
    }
    const { data, error: otpError } = await supabaseAuth.auth.verifyOtp({ email, token, type });
    if (otpError || !data?.session || !data?.user) {
      const msg = otpError?.message || 'Incorrect code.';
      const expired = /expired/i.test(msg);
      return error(res, 400, expired ? 'This code has expired.' : msg, expired ? 'auth_otp_expired' : 'auth_otp_invalid');
    }
    const profile = await getProfile(data.user.id);
    const isAdmin = getAdminEmails().length > 0 && isAdminEmail(data.user.email);
    return response(res, {
      user: {
        id: data.user.id,
        email: data.user.email,
        name: profile?.name || data.user.user_metadata?.name || null,
        avatarUrl: profile?.avatar_url || null,
        isAdmin,
      },
      accessToken: data.session.access_token,
      refreshToken: data.session.refresh_token,
      expiresAt: data.session.expires_at || null,
      expiresIn: data.session.expires_in || null,
    });
  } catch (e) {
    console.error('Auth verify-otp error:', e);
    return error(res, 500, e.message, 'auth_verify_error');
  }
});

// Sends the sign up email (with the code) again.
app.post('/auth/resend-verification', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim();
    if (!email) return error(res, 400, 'Email is required.', 'auth_missing_fields');
    const { error: resendError } = await supabaseAuth.auth.resend({ type: 'signup', email });
    if (resendError) {
      return error(res, 400, resendError.message, 'auth_resend_failed');
    }
    return response(res, { sent: true });
  } catch (e) {
    console.error('Auth resend error:', e);
    return error(res, 500, e.message, 'auth_resend_error');
  }
});

// Sends the password reset email. Always answers "sent" so emails cannot be probed.
app.post('/auth/forgot-password', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim();
    if (!email) return error(res, 400, 'Email is required.', 'auth_missing_fields');
    const redirectTo = process.env.PASSWORD_RESET_REDIRECT_URL || undefined;
    const { error: resetError } = await supabaseAuth.auth.resetPasswordForEmail(
      email,
      redirectTo ? { redirectTo } : undefined
    );
    if (resetError) {
      console.error('Auth forgot-password error:', resetError.message);
      if (/rate|too many/i.test(resetError.message)) {
        return error(res, 429, 'Please wait a minute before asking again.', 'auth_rate_limited');
      }
    }
    return response(res, { sent: true });
  } catch (e) {
    console.error('Auth forgot-password error:', e);
    return error(res, 500, e.message, 'auth_forgot_error');
  }
});

app.post('/auth/logout', auth, async (req, res) => {
  try {
    // Revoke only the current Supabase session. Other devices remain logged in.
    // The access JWT itself remains valid until its exp time, but its refresh
    // token is revoked so the session cannot silently continue after logout.
    const header = String(req.get('authorization') || '').trim();
    const match = header.match(/^Bearer\s+(.+)$/i);
    const accessToken = match?.[1]?.trim();

    if (accessToken) {
      const { error: signOutError } = await supabaseAdmin.auth.signOut(
        accessToken,
        'local'
      );

      if (signOutError) {
        console.error('Auth logout error:', signOutError);
        return error(res, 400, signOutError.message || 'Logout failed.', 'auth_logout_failed');
      }
    }

    return response(res, { success: true });
  } catch (e) {
    console.error('Auth logout error:', e);
    return error(res, 500, e.message || 'Logout failed.', 'auth_logout_error');
  }
});

app.get('/auth/me', auth, async (req, res) => {
  try {
    const profile = await getProfile(req.user.id);
    return response(res, {
      user: {
        id: req.user.id,
        email: profile?.email || req.user.email,
        name: profile?.name || req.user.name || null,
        avatarUrl: profile?.avatar_url || null,
        isAdmin: getAdminEmails().length > 0 && isAdminEmail(req.user.email),
      },
    });
  } catch (e) {
    return error(res, 500, e.message, 'auth_me_error');
  }
});

/*
|--------------------------------------------------------------------------
| ADMIN APIs
|--------------------------------------------------------------------------
|
| All admin writes go through the Supabase service-role client after
| adminAuth has verified the Supabase access token + ADMIN_EMAILS.
|
| Contract:
| - Request fields use camelCase.
| - A small snake_case compatibility layer is accepted on writes.
| - Responses are normalized to the same camelCase contract used by
|   the public APIs.
| - Content counters are recalculated after content mutations so the
|   public fetch APIs do not depend on manually maintained counts.
|
*/

// =========================================================
// ADMIN - FORM OPTIONS
// =========================================================

app.get('/api/admin/form-options', adminAuth, async (req, res) => {
  try {
    const [examsResult, subjectsResult, taxonomyResult, setsResult, questionsResult, patternsResult] = await Promise.all([
      supabaseAdmin.from('exams').select('id,name,code').eq('is_active', true).order('display_order', { ascending: true }),
      supabaseAdmin.from('subjects').select('id,name,exam_id').order('display_order', { ascending: true }).order('name', { ascending: true }),
      supabaseAdmin.from('taxonomy_nodes').select('id,name,node_type,subject_id,exam_id,parent_id').order('display_order', { ascending: true }).order('name', { ascending: true }),
      supabaseAdmin.from('sets').select('id,name,exam_id,subject_id,year,set_type,is_published').order('created_at', { ascending: false }).limit(500),
      supabaseAdmin.from('questions').select('id,question_id,stem,exam_id,subject_id,topic_id').order('created_at', { ascending: false }).limit(1000),
      supabaseAdmin.from('scoring_patterns').select('*').eq('is_active', true).order('display_order', { ascending: true }).order('name', { ascending: true }),
    ]);
    for (const r of [examsResult, subjectsResult, taxonomyResult, setsResult, questionsResult, patternsResult]) if (r.error) throw r.error;
    return response(res, { exams: examsResult.data || [], subjects: subjectsResult.data || [], taxonomy: taxonomyResult.data || [], sets: setsResult.data || [], questions: questionsResult.data || [], scoringPatterns: (patternsResult.data || []).map(mapScoringPattern) });
  } catch (e) {
    return adminFail(res, e, 'admin_form_options_error', 500);
  }
});

// =========================================================
// ADMIN - SYSTEM CHECK
// =========================================================
// This endpoint is intentionally authenticated and never returns
// the actual Supabase key. It is useful on Render to distinguish
// authentication problems from a missing/non-privileged admin key.
app.get('/api/admin/system-check', adminAuth, async (req, res) => {
  try {
    const dbResult = await supabaseAdmin
      .from('exams')
      .select('id')
      .limit(1);

    if (dbResult.error) throw dbResult.error;

    const storageResult =
      await supabaseAdmin.storage.listBuckets();

    if (storageResult.error) throw storageResult.error;

    const bucket = (storageResult.data || []).find(
      (item) => item.name === MEDIA_BUCKET
    );

    return response(res, {
      database: {
        ok: true,
      },
      storage: {
        ok: true,
        bucket: MEDIA_BUCKET,
        exists: Boolean(bucket),
      },
      adminKey: {
        configured: true,
        type: SUPABASE_ADMIN_KEY.startsWith('sb_secret_')
          ? 'supabase_secret'
          : 'legacy_service_role',
      },
    });
  } catch (e) {
    console.error('[ADMIN SYSTEM CHECK ERROR]', e);
    return adminFail(res, e, 'admin_system_check_error', 503);
  }
});

// =========================================================
// ADMIN - MEDIA UPLOAD
// =========================================================

app.post('/api/admin/media/upload', adminAuth, uploadAdminImage);

// =========================================================
// ADMIN HELPERS
// =========================================================

function bodyValue(body, camelName, snakeName, fallback = undefined) {
  if (body && body[camelName] !== undefined) return body[camelName];
  if (body && snakeName && body[snakeName] !== undefined) {
    return body[snakeName];
  }
  return fallback;
}

function requiredText(value, field) {
  if (value === undefined || value === null || String(value).trim() === '') {
    const err = new Error(`${field} is required.`);
    err.status = 400;
    err.code = 'missing_field';
    throw err;
  }
  return String(value).trim();
}

function optionalText(value) {
  if (value === undefined || value === null) return null;
  const text = String(value).trim();
  return text === '' ? null : text;
}

function nullableNumber(value, fallback = null) {
  if (value === undefined || value === null || value === '') return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function positiveInt(value, fallback = 1) {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 ? n : fallback;
}

function optionalPositiveInt(value) {
  if (value === undefined || value === null || value === '') {
    return null;
  }
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 ? n : null;
}

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true') return true;
    if (normalized === 'false') return false;
  }
  return Boolean(value);
}

function requireUpdatedRow(data, label = 'Record') {
  if (!data) {
    const err = new Error(`${label} was not found after update.`);
    err.status = 404;
    err.code = 'record_not_found_after_update';
    throw err;
  }
  return data;
}

// Shows the REAL database error (Supabase/Postgres message, code, details, hint) instead of a generic text.
function adminDbError(e, fallbackCode) {
  const message =
    String(e?.message || "").trim() ||
    String(e?.details || "").trim() ||
    String(e?.hint || "").trim() ||
    (e?.code ? "Database error " + e.code : "") ||
    "Database operation failed (no message from Supabase).";

  const isRls =
    e?.code === "42501" ||
    /row-level security policy/i.test(message) ||
    /violates row-level security/i.test(message);

  const code = isRls
    ? "admin_db_key_not_privileged"
    : (e?.code || fallbackCode);

  const status =
    e?.status ||
    (isRls ? 503 : e?.code === "23505" ? 409 : e?.code === "23503" ? 400 : 500);

  return {
    status,
    message: e?.code && !message.includes(e.code) ? message + " (code " + e.code + ")" : message,
    code,
    details: e?.details || null,
    hint: e?.hint || null,
    dbCode: e?.code || null,
  };
}

function adminFail(res, e, fallbackCode, fallbackStatus = 400) {
  const info = adminDbError(e, fallbackCode);
  // Full error in the server log, so Render logs show the exact cause too.
  console.error("[admin db error]", fallbackCode, JSON.stringify({ message: e?.message, code: e?.code, details: e?.details, hint: e?.hint }));
  return res.status(info.status || fallbackStatus).json({
    success: false,
    message: info.message,
    code: info.code || fallbackCode,
    ...(info.dbCode ? { dbCode: info.dbCode } : {}),
    ...(info.details ? { details: info.details } : {}),
    ...(info.hint ? { hint: info.hint } : {}),
  });
}

function ensureNonEmptyUpdate(update) {
  if (!Object.keys(update).length) {
    const err = new Error('No fields supplied for update.');
    err.status = 400;
    err.code = 'empty_update';
    throw err;
  }
}

function mapExam(row) {
  if (!row) {
    return null;
  }
  return {
    id: row.id ?? null,
    name: row.name ?? null,
    code: row.code ?? null,
    shortName: row.short_name ?? null,
    description: row.description ?? null,
    isActive: Boolean(row.is_active),
    isFeatured: Boolean(row.is_featured),
    displayOrder: Number(row.display_order || 0),
    totalSets: Number(row.total_sets || 0),
    totalQuestionsAvailable: Number(row.total_questions_available || 0),
    freeSets: Number(row.free_sets || 0),
    iconUrl: row.icon_url || null,
    bannerUrl: row.banner_url || null,
    scoringPatternId: row.scoring_pattern_id || null,
    isScoringHighlighted: Boolean(row.is_scoring_highlighted),
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}

function mapSubject(row) {
  return {
    id: row.id,
    name: row.name,
    examId: row.exam_id,
    questionCount: Number(row.question_count || 0),
    nodeType: row.node_type,
    slug: row.slug,
    displayOrder: Number(row.display_order || 0),
    createdAt: row.created_at || null,
  };
}

function mapTaxonomyNode(row) {
  return {
    id: row.id,
    parentId: row.parent_id,
    subjectId: row.subject_id,
    examId: row.exam_id,
    name: row.name,
    nodeType: row.node_type,
    slug: row.slug,
    displayOrder: Number(row.display_order || 0),
    createdAt: row.created_at || null,
  };
}

function mapSet(row) {
  return {
    id: row.id,
    name: row.name,
    examId: row.exam_id,
    subjectId: row.subject_id,
    examName: row.exam_name,
    setType: row.set_type,
    year: row.year,
    totalQuestions: Number(row.total_questions || 0),
    isFree: Boolean(row.is_free),
    isPublished: Boolean(row.is_published),
    accessStatus: row.access_status,
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}


// Load mappings for a batch of question ids (uuid[])
async function loadQuestionMappings(questionIds) {
  const empty = { exams: {}, subjects: {}, topics: {}, sets: {} };
  if (!questionIds || !questionIds.length) return empty;

  const [qe, qs, qt] = await Promise.all([
    supabaseAdmin
      .from("question_exams")
      .select("question_id, exam_id, exams(id,name,code)")
      .in("question_id", questionIds),
    supabaseAdmin
      .from("question_subjects")
      .select("question_id, subject_id, subjects(id,name)")
      .in("question_id", questionIds),
    supabaseAdmin
      .from("question_topics")
      .select("question_id, topic_id, taxonomy_nodes(id,name)")
      .in("question_id", questionIds),
  ]);

  if (qe.error) throw qe.error;
  if (qs.error) throw qs.error;
  if (qt.error) throw qt.error;

  const exams = {}, subjects = {}, topics = {};

  // Deduplicate both IDs and display names. The admin UI must show exactly
  // one value for every selected mapping — never the same mapping twice.
  for (const r of qe.data || []) {
    const bucket = (exams[r.question_id] ||= { ids: [], names: [] });
    if (r.exam_id && !bucket.ids.includes(String(r.exam_id))) {
      bucket.ids.push(String(r.exam_id));
    }
    if (r.exams?.name && !bucket.names.includes(String(r.exams.name))) {
      bucket.names.push(String(r.exams.name));
    }
  }
  for (const r of qs.data || []) {
    const bucket = (subjects[r.question_id] ||= { ids: [], names: [] });
    if (r.subject_id && !bucket.ids.includes(String(r.subject_id))) {
      bucket.ids.push(String(r.subject_id));
    }
    if (r.subjects?.name && !bucket.names.includes(String(r.subjects.name))) {
      bucket.names.push(String(r.subjects.name));
    }
  }
  for (const r of qt.data || []) {
    const bucket = (topics[r.question_id] ||= { ids: [], names: [] });
    if (r.topic_id && !bucket.ids.includes(String(r.topic_id))) {
      bucket.ids.push(String(r.topic_id));
    }
    if (r.taxonomy_nodes?.name && !bucket.names.includes(String(r.taxonomy_nodes.name))) {
      bucket.names.push(String(r.taxonomy_nodes.name));
    }
  }

  return { exams, subjects, topics };
}


async function loadQuestionSets(questionIds) {
  const sets = {};
  if (!questionIds || !questionIds.length) return sets;

  const { data, error } = await supabaseAdmin
    .from('set_questions')
    .select('question_id,set_id,position,sets(id,name,exam_id,subject_id,year,set_type,is_published)')
    .in('question_id', questionIds)
    .order('position', { ascending: true });

  if (error) throw error;

  for (const row of data || []) {
    const bucket = (sets[row.question_id] ||= { ids: [], names: [], records: [] });
    const id = row.set_id ? String(row.set_id) : '';
    const name = row.sets?.name ? String(row.sets.name) : '';
    if (id && !bucket.ids.includes(id)) bucket.ids.push(id);
    if (name && !bucket.names.includes(name)) bucket.names.push(name);
    if (row.sets && !bucket.records.some((x) => x.id === id)) {
      bucket.records.push({
        id,
        name,
        examId: row.sets.exam_id ?? null,
        subjectId: row.sets.subject_id ?? null,
        year: row.sets.year ?? null,
        setType: row.sets.set_type ?? null,
        isPublished: Boolean(row.sets.is_published),
        position: Number(row.position || 0),
      });
    }
  }
  return sets;
}

async function validateQuestionSetCompatibility(questionId, setId) {
  const set = await assertExists('sets', 'id', setId, 'Set');
  const { data: question, error: qError } = await supabaseAdmin
    .from('questions')
    .select('id,exam_id')
    .eq('id', questionId)
    .maybeSingle();
  if (qError) throw qError;
  if (!question) {
    const err = new Error(`Question not found: ${questionId}`);
    err.status = 404;
    err.code = 'question_not_found';
    throw err;
  }

  const { data: mappedExams, error: mapError } = await supabaseAdmin
    .from('question_exams')
    .select('exam_id')
    .eq('question_id', questionId);
  if (mapError) throw mapError;

  const examIds = (mappedExams || []).map((r) => String(r.exam_id));
  const compatible = examIds.length
    ? examIds.includes(String(set.exam_id))
    : (!question.exam_id || String(question.exam_id) === String(set.exam_id));

  if (!compatible) {
    const err = new Error(
      `Question ${questionId} is not compatible with set ${setId}. The set exam must be one of the question's mapped exams.`
    );
    err.status = 400;
    err.code = 'question_set_exam_mismatch';
    throw err;
  }
  return set;
}

async function replaceQuestionSets(questionId, setIds = []) {
  const desired = [...new Set((setIds || []).filter(Boolean).map(String))];
  const { data: currentRows, error: currentError } = await supabaseAdmin
    .from('set_questions')
    .select('set_id,position')
    .eq('question_id', questionId);
  if (currentError) throw currentError;

  const currentIds = (currentRows || []).map((r) => String(r.set_id));
  for (const setId of desired) await validateQuestionSetCompatibility(questionId, setId);

  const removed = currentIds.filter((id) => !desired.includes(id));
  if (removed.length) {
    const { error } = await supabaseAdmin
      .from('set_questions')
      .delete()
      .eq('question_id', questionId)
      .in('set_id', removed);
    if (error) throw error;
    for (const setId of removed) await refreshSetCount(setId);
  }

  const currentSet = new Set(currentIds);
  for (const setId of desired) {
    if (currentSet.has(setId)) continue;
    const { data: last, error: lastError } = await supabaseAdmin
      .from('set_questions')
      .select('position')
      .eq('set_id', setId)
      .order('position', { ascending: false })
      .limit(1)
      .maybeSingle();
    if (lastError) throw lastError;

    const { error } = await supabaseAdmin
      .from('set_questions')
      .insert({
        set_id: setId,
        question_id: questionId,
        position: Number(last?.position || 0) + 1,
      });
    if (error && error.code !== '23505') throw error;
    await refreshSetCount(setId);
  }
}

function mapQuestionAdminWithMappings(row, maps) {
  const base = mapQuestionAdmin(row);

  const e0 = maps.exams[row.id]    || { ids: [], names: [] };
  const s0 = maps.subjects[row.id] || { ids: [], names: [] };
  const t0 = maps.topics[row.id]   || { ids: [], names: [] };
  const set0 = maps.sets?.[row.id] || { ids: [], names: [], records: [] };

  // If a legacy question has not been backfilled yet, expose its old single
  // value as a one-item array. Once mappings exist, only mapping-table values
  // are used for the multi-value UI.
  const examIds = e0.ids.length ? e0.ids : (base.examId ? [String(base.examId)] : []);
  const examNames = e0.names.length ? e0.names : (base.examName ? [String(base.examName)] : []);
  const subjectIds = s0.ids.length ? s0.ids : (base.subjectId ? [String(base.subjectId)] : []);
  const subjectNames = s0.names;
  const topicIds = t0.ids.length ? t0.ids : (base.topicId ? [String(base.topicId)] : []);
  const topicNames = t0.names;

  return {
    ...base,
    examIds: [...new Set(examIds)],
    examNames: [...new Set(examNames)],
    subjectIds: [...new Set(subjectIds)],
    subjectNames: [...new Set(subjectNames)],
    topicIds: [...new Set(topicIds)],
    topicNames: [...new Set(topicNames)],
    setIds: [...new Set(set0.ids)],
    setNames: [...new Set(set0.names)],
    sets: set0.records || [],

    // Legacy DB/API compatibility only. Admin UI never renders these
    // singular values as separate mapping fields.
    examId: examIds[0] ?? null,
    examName: examNames[0] ?? null,
    subjectId: subjectIds[0] ?? null,
    topicId: topicIds[0] ?? null,
  };
}

async function replaceQuestionMappings(questionId, { examIds = [], subjectIds = [], topicIds = [] }) {
  await supabaseAdmin.from("question_exams").delete().eq("question_id", questionId);
  await supabaseAdmin.from("question_subjects").delete().eq("question_id", questionId);
  await supabaseAdmin.from("question_topics").delete().eq("question_id", questionId);

  const jobs = [];

  if (examIds.length) {
    jobs.push(
      supabaseAdmin.from("question_exams").insert(
        examIds.map((exam_id) => ({ question_id: questionId, exam_id }))
      )
    );
  }
  if (subjectIds.length) {
    jobs.push(
      supabaseAdmin.from("question_subjects").insert(
        subjectIds.map((subject_id) => ({ question_id: questionId, subject_id }))
      )
    );
  }
  if (topicIds.length) {
    jobs.push(
      supabaseAdmin.from("question_topics").insert(
        topicIds.map((topic_id) => ({ question_id: questionId, topic_id }))
      )
    );
  }

  const results = await Promise.all(jobs);
  for (const r of results) if (r.error) throw r.error;
}

// Accept both plural (examIds) and singular (examId) from body
function pickIds(body, pluralKey, singularKey) {
  const plural = body?.[pluralKey];
  if (Array.isArray(plural)) {
    return [...new Set(plural.filter(Boolean).map(String))];
  }
  const single = body?.[singularKey];
  if (single) return [String(single)];
  return [];
}

function mapQuestionAdmin(row) {
  return {
    id: row.id,
    questionId: row.question_id,
    stem: row.stem,
    questionType: row.question_type,
    difficulty: row.difficulty,
    sourceYear: row.source_year,
    examName: row.exam_name,
    examId: row.exam_id,
    subjectId: row.subject_id,
    topicId: row.topic_id,
    options: row.options || {},
    correctOption: row.correct_option,
    explanation: row.explanation,
    imageUrl: row.image_url,
    hasImage: Boolean(row.has_image),
    isActive: Boolean(row.is_active),
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}

function mapBanner(row) {
  return {
    id: row.id,
    title: row.title,
    subtitle: row.subtitle,
    imageUrl: row.image_url,
    isActive: Boolean(row.is_active),
    sortOrder: Number(row.sort_order || 0),
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}

function mapPlan(row) {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    durationDays: Number(row.duration_days || 0),
    price: row.price === null ? null : String(row.price),
    mrp: row.mrp === null ? null : String(row.mrp),
    currency: row.currency,
    isActive: Boolean(row.is_active),
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}

function mapProduct(row) {
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    category: row.category,
    type: row.type,
    price: row.price === null ? null : String(row.price),
    salePrice: row.sale_price === null ? null : String(row.sale_price),
    mrp: row.mrp === null ? null : String(row.mrp),
    currency: row.currency,
    stock: row.stock,
    isActive: Boolean(row.is_active),
    featured: Boolean(row.featured),
    isFeatured: Boolean(row.featured),
    inStock: row.stock === null || Number(row.stock || 0) > 0,
    requiresShipping: String(row.type || '').toUpperCase() !== 'DIGITAL',
    hasOffer: row.sale_price !== null && row.price !== null && Number(row.sale_price) < Number(row.price),
    discountPercent: row.sale_price !== null && row.mrp !== null && Number(row.mrp) > 0 ? Math.max(0, Math.round((1 - Number(row.sale_price) / Number(row.mrp)) * 100)) : null,
    offerLabel: row.sale_price !== null && row.mrp !== null && Number(row.mrp) > 0 ? `${Math.max(0, Math.round((1 - Number(row.sale_price) / Number(row.mrp)) * 100))}% OFF` : null,
    imageUrl: row.image_url || null,
    secondImageUrl: row.image_url_2 || null,
    thirdImageUrl: row.image_url_3 || null,
    fourthImageUrl: row.image_url_4 || null,
    imageUrls: [row.image_url, row.image_url_2, row.image_url_3, row.image_url_4].filter(Boolean),
    // product page (app): badge, duration, rating, subject, pack size, access note
    badge: row.badge || null,
    durationLabel: row.duration_label || null,
    rating: row.rating === null || row.rating === undefined ? null : Number(row.rating),
    ratingCount: Number(row.rating_count || 0),
    subjectLabel: row.subject_label || null,
    packSize: row.pack_size || null,
    accessNote: row.access_note || null,
    displayOrder: Number(row.display_order || 0),
    createdAt: row.created_at || null,
    updatedAt: row.updated_at || null,
  };
}

/** Product page / grid fields shared by admin create and update. */
function productExtraPayload(body, partial) {
  const out = {};
  const has = (a, b) => body[a] !== undefined || (b && body[b] !== undefined);
  const text = (camel, snake, col) => {
    if (!partial || has(camel, snake)) out[col] = optionalText(bodyValue(body, camel, snake));
  };
  text('badge', 'badge', 'badge');
  text('durationLabel', 'duration_label', 'duration_label');
  text('subjectLabel', 'subject_label', 'subject_label');
  text('packSize', 'pack_size', 'pack_size');
  text('accessNote', 'access_note', 'access_note');
  text('secondImageUrl', 'image_url_2', 'image_url_2');
  text('thirdImageUrl', 'image_url_3', 'image_url_3');
  text('fourthImageUrl', 'image_url_4', 'image_url_4');
  if (!partial || has('rating')) {
    const r = nullableNumber(bodyValue(body, 'rating', 'rating'));
    out.rating = r === null ? null : Math.min(5, Math.max(0, Math.round(r * 10) / 10));
  }
  if (!partial || has('ratingCount', 'rating_count')) {
    out.rating_count = Math.max(0, Math.floor(nullableNumber(bodyValue(body, 'ratingCount', 'rating_count'), 0) || 0));
  }
  if (!partial || has('displayOrder', 'display_order')) {
    out.display_order = Math.floor(nullableNumber(bodyValue(body, 'displayOrder', 'display_order'), 0) || 0);
  }
  return out;
}

function mapModeRule(row) {
  return {
    id: row.id,
    source: row.source,
    mode: row.mode,
    minQuestions: Number(row.min_questions || 1),
    maxQuestions: Number(row.max_questions || 30),
    timerType: row.timer_type,
    allowResume: Boolean(row.allow_resume),
    allowSkip: Boolean(row.allow_skip),
    allowInstantFeedback: Boolean(row.allow_instant_feedback),
    allowExplanation: Boolean(row.allow_explanation),
    createdAt: row.created_at || null,
  };
}

async function assertExists(table, column, value, label) {
  const { data, error: dbError } = await supabaseAdmin
    .from(table)
    .select('*')
    .eq(column, value)
    .limit(1)
    .maybeSingle();

  if (dbError) throw dbError;
  if (!data) {
    const err = new Error(`${label || table} not found.`);
    err.status = 404;
    err.code = `${table}_not_found`;
    throw err;
  }
  return data;
}

// Multi-mapping validation for questions.
// A question may belong to many exams, subjects and topics. Relations are
// validated as sets instead of comparing one legacy exam_id/subject_id pair.
async function validateQuestionMappingRelations(examIds = [], subjectIds = [], topicIds = []) {
  const exams = [...new Set((examIds || []).filter(Boolean).map(String))];
  const subjects = [...new Set((subjectIds || []).filter(Boolean).map(String))];
  const topics = [...new Set((topicIds || []).filter(Boolean).map(String))];

  if (subjects.length) {
    const { data, error } = await supabaseAdmin
      .from('subjects')
      .select('id,exam_id')
      .in('id', subjects);
    if (error) throw error;

    const byId = new Map((data || []).map((row) => [String(row.id), row]));
    for (const subjectId of subjects) {
      const subject = byId.get(subjectId);
      if (!subject) {
        const err = new Error(`Subject not found: ${subjectId}`);
        err.status = 404;
        err.code = 'subjects_not_found';
        throw err;
      }

      // If exams were selected, a subject with an owning exam must match at
      // least one of them. A subject with no exam_id is treated as universal.
      if (exams.length && subject.exam_id && !exams.includes(String(subject.exam_id))) {
        const err = new Error(
          `Subject "${subjectId}" belongs to exam "${subject.exam_id}", which is not among the selected exams.`
        );
        err.status = 400;
        err.code = 'subject_exam_mismatch';
        throw err;
      }
    }
  }

  if (topics.length) {
    const { data, error } = await supabaseAdmin
      .from('taxonomy_nodes')
      .select('id,exam_id,subject_id')
      .in('id', topics);
    if (error) throw error;

    const byId = new Map((data || []).map((row) => [String(row.id), row]));
    const selectedSubjects = new Set(subjects);
    const selectedExams = new Set(exams);

    for (const topicId of topics) {
      const topic = byId.get(topicId);
      if (!topic) {
        const err = new Error(`Topic not found: ${topicId}`);
        err.status = 404;
        err.code = 'taxonomy_nodes_not_found';
        throw err;
      }

      if (
        selectedExams.size &&
        topic.exam_id &&
        !selectedExams.has(String(topic.exam_id))
      ) {
        const err = new Error(
          `Topic "${topicId}" belongs to exam "${topic.exam_id}", which is not among the selected exams.`
        );
        err.status = 400;
        err.code = 'topic_exam_mismatch';
        throw err;
      }

      if (
        selectedSubjects.size &&
        topic.subject_id &&
        !selectedSubjects.has(String(topic.subject_id))
      ) {
        const err = new Error(
          `Topic "${topicId}" belongs to subject "${topic.subject_id}", which is not among the selected subjects.`
        );
        err.status = 400;
        err.code = 'topic_subject_mismatch';
        throw err;
      }
    }
  }
}

// Keep the old single-value helpers for non-question resources.
async function validateSubjectExamRelationMulti(subjectIds, examIds) {
  return validateQuestionMappingRelations(examIds, subjectIds, []);
}

// Backward-compatible single-value validator used by Sets/Taxonomy routes.
// Question routes use validateQuestionMappingRelations() directly so they can
// validate multiple exams, subjects and topics at once.
async function validateSubjectExamRelation(subjectId, examId) {
  return validateQuestionMappingRelations(
    examId ? [String(examId)] : [],
    subjectId ? [String(subjectId)] : [],
    []
  );
}

async function validateTopicRelations(topicId, examId, subjectId) {
  return validateQuestionMappingRelations(
    examId ? [examId] : [],
    subjectId ? [subjectId] : [],
    topicId ? [topicId] : []
  );
}

async function validateQuestionPayloadRelations(payloads = []) {
  const examIds = [...new Set(payloads.flatMap((p) => pickIds(p, 'examIds', 'examId')) .filter(Boolean))];
  const subjectIds = [...new Set(payloads.flatMap((p) => pickIds(p, 'subjectIds', 'subjectId')) .filter(Boolean))];
  const topicIds = [...new Set(payloads.flatMap((p) => pickIds(p, 'topicIds', 'topicId')) .filter(Boolean))];
  return validateQuestionMappingRelations(examIds, subjectIds, topicIds);
}

async function refreshExamCounts(examIds = []) {
  const ids = [...new Set((examIds || []).filter(Boolean))];
  for (const examId of ids) {
    const [setsResult, questionsResult, freeSetsResult] = await Promise.all([
      supabaseAdmin
        .from('sets')
        .select('id', { count: 'exact', head: true })
        .eq('exam_id', examId),

      supabaseAdmin
        .from('question_exams')
        .select('question_id', { count: 'exact', head: true })
        .eq('exam_id', examId),

      supabaseAdmin
        .from('sets')
        .select('id', { count: 'exact', head: true })
        .eq('exam_id', examId)
        .eq('is_free', true),
    ]);

    if (setsResult.error) throw setsResult.error;
    if (questionsResult.error) throw questionsResult.error;
    if (freeSetsResult.error) throw freeSetsResult.error;

    const { error: updateError } = await supabaseAdmin
      .from('exams')
      .update({
        total_sets: setsResult.count || 0,
        total_questions_available: questionsResult.count || 0,
        free_sets: freeSetsResult.count || 0,
        updated_at: now(),
      })
      .eq('id', examId);

    if (updateError) throw updateError;
  }
}

async function refreshSubjectCounts(subjectIds = []) {
  const ids = [...new Set((subjectIds || []).filter(Boolean))];

  for (const subjectId of ids) {
    const { count, error: countError } = await supabaseAdmin
      .from('question_subjects')
      .select('question_id', { count: 'exact', head: true })
      .eq('subject_id', subjectId);

    if (countError) throw countError;

    const { error: updateError } = await supabaseAdmin
      .from('subjects')
      .update({
        question_count: count || 0,
      })
      .eq('id', subjectId);

    if (updateError) throw updateError;
  }
}

async function refreshSetCount(setId) {
  const { count, error: countError } = await supabaseAdmin
    .from('set_questions')
    .select('id', { count: 'exact', head: true })
    .eq('set_id', setId);

  if (countError) throw countError;

  const { data: set, error: setError } = await supabaseAdmin
    .from('sets')
    .select('exam_id')
    .eq('id', setId)
    .maybeSingle();

  if (setError) throw setError;

  const { error: updateError } = await supabaseAdmin
    .from('sets')
    .update({
      total_questions: count || 0,
      updated_at: now(),
    })
    .eq('id', setId);

  if (updateError) throw updateError;

  if (set?.exam_id) {
    await refreshExamCounts([set.exam_id]);
  }

  return count || 0;
}

function slugify(value, fallback = 'item') {
  const text = String(value || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  return text || fallback;
}

async function generatedTextId(table, base, prefix = 'item') {
  const safeBase = slugify(base, prefix).slice(0, 60);
  const candidate = `${prefix}-${safeBase}`.slice(0, 120);
  const { data, error: lookupError } = await supabaseAdmin.from(table).select('id').eq('id', candidate).limit(1).maybeSingle();
  if (lookupError) throw lookupError;
  if (!data) return candidate;
  return `${candidate}-${crypto.randomBytes(3).toString('hex')}`.slice(0, 120);
}

// Optional admin-typed id (create) / new id (rename). Returns null when empty.
function customRecordId(value, label) {
  const raw = value === undefined || value === null ? '' : String(value).trim();
  if (!raw) return null;
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{1,118}$/.test(raw)) {
    const err = new Error(`${label} may only contain letters, numbers, dashes and underscores (2-119 characters).`);
    err.status = 400;
    err.code = 'invalid_id';
    throw err;
  }
  return raw;
}

async function assertIdFree(table, id, label) {
  const { data, error: lookupError } = await supabaseAdmin.from(table).select('id').eq('id', id).limit(1).maybeSingle();
  if (lookupError) throw lookupError;
  if (data) {
    const err = new Error(`${label} "${id}" is already in use. Choose a different ID.`);
    err.status = 409;
    err.code = 'id_taken';
    throw err;
  }
}

// Renames a primary key and every reference to it (see sql/2026-11-editable-ids.sql).
async function renameRecordId(table, oldId, newId, label) {
  if (newId === oldId) return oldId;
  await assertIdFree(table, newId, label);
  const { error: rpcError } = await supabaseAdmin.rpc('admin_rename_id', {
    p_table: table,
    p_old: oldId,
    p_new: newId,
  });
  if (rpcError) {
    if (/admin_rename_id/.test(rpcError.message || '') && /(find|exist|schema cache)/i.test(rpcError.message || '')) {
      const err = new Error('ID rename is not set up yet. Run sql/2026-11-editable-ids.sql in Supabase first.');
      err.status = 500;
      err.code = 'rename_not_installed';
      throw err;
    }
    throw rpcError;
  }
  return newId;
}

function questionPayload(body = {}) {
  const questionId = bodyValue(body, 'questionId', 'question_id');
  const stem = bodyValue(body, 'stem');
  const questionType = bodyValue(body, 'questionType', 'question_type', 'MCQ');
  const difficulty = bodyValue(body, 'difficulty', 'difficulty', 1);
  const sourceYear = bodyValue(body, 'sourceYear', 'source_year');
  const examName = bodyValue(body, 'examName', 'exam_name');
  const examId = bodyValue(body, 'examId', 'exam_id');
  const subjectId = bodyValue(body, 'subjectId', 'subject_id');
  const topicId = bodyValue(body, 'topicId', 'topic_id');
  const options = bodyValue(body, 'options', 'options', {});
  const correctOption = bodyValue(body, 'correctOption', 'correct_option', null);
  const explanation = bodyValue(body, 'explanation');
  const imageUrl = bodyValue(body, 'imageUrl', 'image_url');
  const hasImage = bodyValue(body, 'hasImage', 'has_image', Boolean(imageUrl));

  // is_active — default FALSE (inactive until reviewed)
  const isActiveRaw = bodyValue(body, 'isActive', 'is_active', true);
  const isActive =
    isActiveRaw === true ||
    isActiveRaw === 'true' ||
    isActiveRaw === 1 ||
    isActiveRaw === '1';

  const cleanStem = requiredText(stem, 'stem');

  if (
    String(questionType).toUpperCase() === 'MCQ' &&
    (correctOption === undefined ||
      correctOption === null ||
      String(correctOption).trim() === '')
  ) {
    const err = new Error('correctOption is required for MCQ questions.');
    err.status = 400;
    err.code = 'missing_correct_option';
    throw err;
  }

  if (String(questionType).toUpperCase() === 'MCQ') {
    const invalidOptions =
      options === null ||
      typeof options !== 'object' ||
      (Array.isArray(options) && options.length === 0) ||
      (!Array.isArray(options) && Object.keys(options).length === 0);

    if (invalidOptions) {
      const err = new Error(
        'options must be a non-empty JSON object/array for MCQ questions.'
      );
      err.status = 400;
      err.code = 'invalid_options';
      throw err;
    }
  }

  return {
    question_id: optionalText(questionId) || `q-${crypto.randomUUID()}`,
    stem: cleanStem,
    question_type: String(questionType),
    difficulty: nullableNumber(difficulty, 1),
    source_year: nullableNumber(sourceYear),
    exam_name: optionalText(examName),
    exam_id: optionalText(examId),
    subject_id: optionalText(subjectId),
    topic_id: optionalText(topicId),
    options,
    correct_option: optionalText(correctOption),
    explanation: optionalText(explanation),
    image_url: optionalText(imageUrl),
    has_image: parseBoolean(hasImage, Boolean(imageUrl)),
    is_active: isActive, // default true
  };
}

function setPayload(body = {}) {
  return {
    name: requiredText(
      bodyValue(body, 'name'),
      'name'
    ),
    exam_id: requiredText(
      bodyValue(body, 'examId', 'exam_id'),
      'examId'
    ),
    exam_name: optionalText(
      bodyValue(body, 'examName', 'exam_name')
    ),
    subject_id: optionalText(
      bodyValue(body, 'subjectId', 'subject_id')
    ),
    set_type: String(
      bodyValue(body, 'setType', 'set_type', 'PYQ')
    ),
    year:
      String(bodyValue(body, 'setType', 'set_type', 'PYQ')).toUpperCase() === 'MOCK'
        ? null
        : nullableNumber(bodyValue(body, 'year'), null),
    total_questions: 0,
    is_free: Boolean(
      bodyValue(body, 'isFree', 'is_free', false)
    ),
    is_published: Boolean(
      bodyValue(body, 'isPublished', 'is_published', false)
    ),
    access_status: String(
      bodyValue(body, 'accessStatus', 'access_status', 'locked')
    ),
  };
}

async function replaceSetQuestions(setId, questionIds = []) {
  const uniqueIds = [...new Set(
    (questionIds || []).filter(Boolean).map(String)
  )];

  if (!uniqueIds.length) {
    const { error: deleteError } = await supabaseAdmin
      .from('set_questions')
      .delete()
      .eq('set_id', setId);

    if (deleteError) throw deleteError;
    return [];
  }

  const set = await assertExists('sets', 'id', setId, 'Set');

  const { data: questions, error: questionError } = await supabaseAdmin
    .from('questions')
    .select('id,exam_id')
    .in('id', uniqueIds);

  if (questionError) throw questionError;

  const found = new Set((questions || []).map((q) => q.id));
  const missing = uniqueIds.filter((qid) => !found.has(qid));

  if (missing.length) {
    const err = new Error(
      `Question(s) not found: ${missing.join(', ')}`
    );
    err.status = 404;
    err.code = 'questions_not_found';
    throw err;
  }

  const questionIdsForSetCheck = (questions || []).map((q) => q.id);
  const { data: questionExamLinks, error: questionExamLinkError } = questionIdsForSetCheck.length
    ? await supabaseAdmin
        .from('question_exams')
        .select('question_id,exam_id')
        .in('question_id', questionIdsForSetCheck)
    : { data: [], error: null };
  if (questionExamLinkError) throw questionExamLinkError;

  const examLinksByQuestion = new Map();
  for (const link of questionExamLinks || []) {
    const list = examLinksByQuestion.get(link.question_id) || [];
    list.push(String(link.exam_id));
    examLinksByQuestion.set(link.question_id, list);
  }

  const mismatched = (questions || [])
    .filter((q) => {
      const mappedExams = examLinksByQuestion.get(q.id) || [];
      if (mappedExams.length) return !mappedExams.includes(String(set.exam_id));
      return Boolean(q.exam_id && q.exam_id !== set.exam_id);
    })
    .map((q) => q.id);

  if (mismatched.length) {
    const err = new Error(
      `Question(s) belong to a different exam: ${mismatched.join(', ')}`
    );
    err.status = 400;
    err.code = 'question_exam_mismatch';
    throw err;
  }

  const rows = uniqueIds.map((questionId, index) => ({
    set_id: setId,
    question_id: questionId,
    position: index + 1,
  }));

  const { error: deleteError } = await supabaseAdmin
    .from('set_questions')
    .delete()
    .eq('set_id', setId);

  if (deleteError) throw deleteError;

  const { data, error: insertError } = await supabaseAdmin
    .from('set_questions')
    .insert(rows)
    .select('*')
    .order('position', { ascending: true });

  if (insertError) throw insertError;

  return data || [];
}

// =========================================================
// ADMIN - DATABASE DIAGNOSTICS
// =========================================================

app.get('/api/admin/diagnostics', adminAuth, async (req, res) => {
  try {
    // A tiny privileged read confirms the backend is using the admin client.
    const { error: dbError } = await supabaseAdmin
      .from('app_config')
      .select('key')
      .limit(1);

    if (dbError) throw dbError;

    return response(res, {
      ok: true,
      database: 'connected',
      adminClient: 'privileged',
      writes: 'server-side only',
    });
  } catch (e) {
    return adminFail(res, e, 'admin_database_diagnostics_error', 503);
  }
});

// =========================================================
// ADMIN - DASHBOARD
// =========================================================

app.get('/api/admin/dashboard', adminAuth, async (req, res) => {
  try {
    const [
      exams,
      subjects,
      taxonomy,
      sets,
      questions,
      users,
      sessions,
      products,
      plans,
      banners,
    ] = await Promise.all([
      supabaseAdmin.from('exams').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('subjects').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('taxonomy_nodes').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('sets').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('questions').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('profiles').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('sessions').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('market_products').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('subscription_plans').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('banners').select('id', { count: 'exact', head: true }),
    ]);

    for (const result of [
      exams, subjects, taxonomy, sets, questions,
      users, sessions, products, plans, banners,
    ]) {
      if (result.error) throw result.error;
    }

    return response(res, {
      stats: {
        exams: exams.count || 0,
        subjects: subjects.count || 0,
        taxonomyNodes: taxonomy.count || 0,
        sets: sets.count || 0,
        questions: questions.count || 0,
        users: users.count || 0,
        sessions: sessions.count || 0,
        products: products.count || 0,
        subscriptionPlans: plans.count || 0,
        banners: banners.count || 0,
      },
    });
  } catch (e) {
    return adminFail(res, e, 'admin_dashboard_error', 500);
  }
});

// =========================================================
// ADMIN - EXAMS
// =========================================================

app.get('/api/admin/exams', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('exams')
      .select('*')
      .order('display_order', { ascending: true })
      .order('name', { ascending: true });

    if (req.query.active !== undefined) {
      query = query.eq('is_active', String(req.query.active) === 'true');
    }

    const { data, error: dbError } = await query;
    if (dbError) throw dbError;

    return response(res, {
      exams: (data || []).map(mapExam),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_exams_error', 500);
  }
});

app.post('/api/admin/exams', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const name = requiredText(bodyValue(body, 'name'), 'name');

    const payload = {
      id: customRecordId(bodyValue(body, 'id'), 'Exam ID') || (await generatedTextId('exams', name, 'exam')),
      name,
      code: optionalText(bodyValue(body, 'code')),
      short_name: optionalText(bodyValue(body, 'shortName', 'short_name')),
      description: optionalText(bodyValue(body, 'description')),
      is_active: parseBoolean(bodyValue(body, 'isActive', 'is_active', true)),
      is_featured: parseBoolean(bodyValue(body, 'isFeatured', 'is_featured', false)),
      display_order: number(bodyValue(body, 'displayOrder', 'display_order', 0)),
      total_sets: 0,
      total_questions_available: 0,
      free_sets: 0,
      icon_url: optionalText(bodyValue(body, 'iconUrl', 'icon_url')),
      banner_url: optionalText(bodyValue(body, 'bannerUrl', 'banner_url')),
      scoring_pattern_id: await validScoringPatternId(
        bodyValue(body, 'scoringPatternId', 'scoring_pattern_id')
      ),
      is_scoring_highlighted: parseBoolean(
        bodyValue(body, 'isScoringHighlighted', 'is_scoring_highlighted', false)
      ),
    };

    if (payload.is_scoring_highlighted) await assertExamHighlightRoom(null);
    await assertIdFree('exams', payload.id, 'Exam ID');

    const { data, error: dbError } = await supabaseAdmin
      .from('exams')
      .insert(payload)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;

    return response(res, { exam: mapExam(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_exam_create_error');
  }
});

app.patch('/api/admin/exams/:id', adminAuth, async (req, res) => {
  try {
    const examId = String(req.params.id || '').trim();
    if (!examId) {
      return error(res, 400, 'Exam id is required.', 'exam_id_required');
    }

    // Resolve the incoming value before querying. The frontend may send either
    // the database id or the human-readable exam code.
    let resolvedExamId = examId;
    let existing = null;

    const { data: existingExam, error: existingError } = await supabaseAdmin
      .from('exams')
      .select('*')
      .eq('id', examId)
      .limit(1)
      .maybeSingle();

    if (existingError) throw existingError;
    existing = existingExam;

    // Accept either the database id or the human-readable exam code.
    // Id is always preferred when both happen to match.
    if (!existing) {
      const { data: examByCode, error: codeError } = await supabaseAdmin
        .from('exams')
        .select('*')
        .eq('code', examId)
        .limit(1)
        .maybeSingle();

      if (codeError) throw codeError;
      if (examByCode) {
        existing = examByCode;
        resolvedExamId = examByCode.id;
      }
    }

    if (!existing) {
      return error(res, 404, `Exam not found by id or code: ${examId}`, 'exam_not_found');
    }

    const body = req.body || {};
    const update = {};

    const wantedExamId = customRecordId(bodyValue(body, 'newId', 'new_id'), 'Exam ID');
    let examRenamed = false;
    if (wantedExamId && wantedExamId !== resolvedExamId) {
      resolvedExamId = await renameRecordId('exams', resolvedExamId, wantedExamId, 'Exam ID');
      res.locals.auditEntityId = resolvedExamId;
      examRenamed = true;
    }

    if (
      body.name !== undefined ||
      body.examName !== undefined ||
      body.exam_name !== undefined
    ) {
      const name = body.name ?? body.examName ?? body.exam_name;
      update.name = requiredText(name, 'name');
    }
    if (body.code !== undefined) update.code = optionalText(body.code);
    if (body.shortName !== undefined || body.short_name !== undefined) {
      update.short_name = optionalText(bodyValue(body, 'shortName', 'short_name'));
    }
    if (body.description !== undefined) {
      update.description = optionalText(body.description);
    }
    if (body.iconUrl !== undefined || body.icon_url !== undefined) {
      update.icon_url = optionalText(bodyValue(body, 'iconUrl', 'icon_url'));
    }
    if (body.bannerUrl !== undefined || body.banner_url !== undefined) {
      update.banner_url = optionalText(bodyValue(body, 'bannerUrl', 'banner_url'));
    }
    if (body.isScoringHighlighted !== undefined || body.is_scoring_highlighted !== undefined) {
      update.is_scoring_highlighted = parseBoolean(
        bodyValue(body, 'isScoringHighlighted', 'is_scoring_highlighted')
      );
      if (update.is_scoring_highlighted && !existing.is_scoring_highlighted) {
        await assertExamHighlightRoom(resolvedExamId);
      }
    }
    if (body.scoringPatternId !== undefined || body.scoring_pattern_id !== undefined) {
      update.scoring_pattern_id = await validScoringPatternId(
        bodyValue(body, 'scoringPatternId', 'scoring_pattern_id')
      );
    }
    if (body.isActive !== undefined || body.is_active !== undefined) {
      update.is_active = parseBoolean(bodyValue(body, 'isActive', 'is_active'));
    }
    if (body.isFeatured !== undefined || body.is_featured !== undefined) {
      update.is_featured = parseBoolean(bodyValue(body, 'isFeatured', 'is_featured'));
    }
    if (body.displayOrder !== undefined || body.display_order !== undefined) {
      update.display_order = number(bodyValue(body, 'displayOrder', 'display_order', 0));
    }

    if (!Object.keys(update).length && !examRenamed) {
      return error(res, 400, 'No fields supplied for update.', 'empty_update');
    }

    update.updated_at = now();

    // Ask Supabase to return the row actually affected by the UPDATE.
    // This prevents a silent 200 when the UPDATE matched zero rows and also
    // lets us verify that the database stored the requested name.
    const { data: updatedExam, error: updateError } = await supabaseAdmin
      .from('exams')
      .update(update)
      .eq('id', resolvedExamId)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (updateError) throw updateError;

    if (!updatedExam) {
      console.error('[ADMIN EXAM UPDATE NO ROW]', {
        requestedExamId: examId,
        resolvedExamId,
        update,
      });
      return error(
        res,
        404,
        `Exam update matched no database row: ${resolvedExamId}`,
        'exam_update_no_row'
      );
    }

    if (
      update.name !== undefined &&
      String(updatedExam.name ?? '') !== String(update.name)
    ) {
      console.error('[ADMIN EXAM UPDATE VERIFY FAILED]', {
        requestedExamId: examId,
        resolvedExamId,
        requestedName: update.name,
        storedName: updatedExam.name,
      });
      return error(
        res,
        500,
        `Database did not retain the requested exam name. Requested: ${update.name}; stored: ${updatedExam.name ?? ''}`,
        'exam_update_verification_failed'
      );
    }

    if (process.env.ADMIN_DEBUG_LOGS === 'true') {
      console.log('[ADMIN EXAM UPDATED]', {
        requestedExamId: examId,
        resolvedExamId,
        update,
        updatedName: updatedExam?.name,
      });
    }

    return response(res, { exam: mapExam(updatedExam) });
  } catch (e) {
    console.error('[ADMIN EXAM UPDATE ERROR]', {
      message: e?.message,
      code: e?.code,
      details: e?.details,
      hint: e?.hint,
      examId: req.params.id,
    });
    return adminFail(res, e, 'admin_exam_update_error', 500);
  }
});

// Temporary admin diagnostic: confirms whether the supplied exam key is an id or code.
app.get('/api/admin/debug/exam/:id', adminAuth, async (req, res) => {
  try {
    const value = String(req.params.id || '').trim();

    const byId = await supabaseAdmin
      .from('exams')
      .select('*')
      .eq('id', value)
      .limit(1)
      .maybeSingle();

    const byCode = await supabaseAdmin
      .from('exams')
      .select('*')
      .eq('code', value)
      .limit(1)
      .maybeSingle();

    return response(res, {
      requested: value,
      byId: {
        found: Boolean(byId.data),
        error: byId.error?.message || null,
        row: byId.data || null,
      },
      byCode: {
        found: Boolean(byCode.data),
        error: byCode.error?.message || null,
        row: byCode.data || null,
      },
    });
  } catch (e) {
    return adminFail(res, e, 'debug_exam_error', 500);
  }
});


app.delete('/api/admin/exams/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('exams', 'id', req.params.id, 'Exam');

    const { error: dbError } = await supabaseAdmin
      .from('exams')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_exam_delete_error');
  }
});

// =========================================================
// ADMIN - SUBJECTS
// =========================================================

app.get('/api/admin/subjects', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('subjects')
      .select('*')
      .order('display_order', { ascending: true })
      .order('name', { ascending: true });

    const examId = req.query.examId || req.query.exam_id;
    if (examId) query = query.eq('exam_id', examId);

    const { data, error: dbError } = await query;
    if (dbError) throw dbError;

    return response(res, {
      subjects: (data || []).map(mapSubject),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_subjects_error', 500);
  }
});

app.post('/api/admin/subjects', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};

    const name = requiredText(bodyValue(body, 'name'), 'name');

    // Root subject ke liye examId optional hai
    const rawExamId = bodyValue(body, 'examId', 'exam_id');
    const examId = rawExamId ? optionalText(rawExamId) : null;

    // Sirf examId diya gaya ho tabhi exam existence check karo
    if (examId) {
      await assertExists('exams', 'id', examId, 'Exam');
    }

    const payload = {
      id: await generatedTextId(
        'subjects',
        `${examId || 'root'}-${name}`,
        'subject'
      ),
      name,
      exam_id: examId,
      question_count: 0,
      node_type: String(
        bodyValue(body, 'nodeType', 'node_type', 'SUBJECT')
      ),
      slug: optionalText(bodyValue(body, 'slug')),
      display_order: number(
        bodyValue(body, 'displayOrder', 'display_order', 0)
      ),
    };

    const { data, error: dbError } = await supabaseAdmin
      .from('subjects')
      .insert(payload)
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(
      res,
      {
        subject: mapSubject(data),
      },
      201
    );
  } catch (e) {
    return adminFail(res, e, 'admin_subject_create_error');
  }
});

app.patch('/api/admin/subjects/:id', adminAuth, async (req, res) => {
  try {
    const current = await assertExists('subjects', 'id', req.params.id, 'Subject');
    const body = req.body || {};
    const update = {};

    if (
      body.name !== undefined ||
      body.examName !== undefined ||
      body.exam_name !== undefined
    ) {
      const name = body.name ?? body.examName ?? body.exam_name;
      update.name = requiredText(name, 'name');
    }

  if (body.examId !== undefined || body.exam_id !== undefined) {
  const rawExamId = bodyValue(body, 'examId', 'exam_id');
  const examId = rawExamId ? optionalText(rawExamId) : null;

  if (examId) {
    await assertExists('exams', 'id', examId, 'Exam');
  }

  update.exam_id = examId;
}

    if (body.nodeType !== undefined || body.node_type !== undefined) {
      update.node_type = String(bodyValue(body, 'nodeType', 'node_type'));
    }
    if (body.slug !== undefined) update.slug = optionalText(body.slug);
    if (body.displayOrder !== undefined || body.display_order !== undefined) {
      update.display_order = number(bodyValue(body, 'displayOrder', 'display_order', 0));
    }

    ensureNonEmptyUpdate(update);

    const { data, error: dbError } = await supabaseAdmin
      .from('subjects')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Subject');

    if (current.exam_id !== data.exam_id) {
      await refreshExamCounts([current.exam_id, data.exam_id]);
    }

    return response(res, { subject: mapSubject(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_subject_update_error');
  }
});

app.delete('/api/admin/subjects/:id', adminAuth, async (req, res) => {
  try {
    const current = await assertExists('subjects', 'id', req.params.id, 'Subject');

    const { error: dbError } = await supabaseAdmin
      .from('subjects')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    if (current.exam_id) await refreshExamCounts([current.exam_id]);

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_subject_delete_error');
  }
});

// =========================================================
// ADMIN - TAXONOMY NODES
// =========================================================

app.get('/api/admin/taxonomy', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('taxonomy_nodes')
      .select('*')
      .order('display_order', { ascending: true })
      .order('name', { ascending: true });

    const examId = req.query.examId || req.query.exam_id;
    const subjectId = req.query.subjectId || req.query.subject_id;
    const parentId = req.query.parentId || req.query.parent_id;

    if (examId) query = query.eq('exam_id', examId);
    if (subjectId) query = query.eq('subject_id', subjectId);
    if (parentId) query = query.eq('parent_id', parentId);

    const { data, error: dbError } = await query;
    if (dbError) throw dbError;

    return response(res, {
      nodes: (data || []).map(mapTaxonomyNode),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_taxonomy_error', 500);
  }
});

app.get('/api/admin/taxonomy/:id', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('taxonomy_nodes')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (dbError) throw dbError;
    if (!data) return error(res, 404, 'Taxonomy node not found.', 'taxonomy_not_found');

    return response(res, { node: mapTaxonomyNode(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_taxonomy_get_error');
  }
});

app.post('/api/admin/taxonomy', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const name = requiredText(bodyValue(body, 'name'), 'name');
    const nodeType = requiredText(
      bodyValue(body, 'nodeType', 'node_type'),
      'nodeType'
    );

    const parentId = optionalText(bodyValue(body, 'parentId', 'parent_id'));
    const subjectId = optionalText(bodyValue(body, 'subjectId', 'subject_id'));
    const examId = optionalText(bodyValue(body, 'examId', 'exam_id'));

    if (parentId) await assertExists('taxonomy_nodes', 'id', parentId, 'Parent taxonomy node');
    if (subjectId) await assertExists('subjects', 'id', subjectId, 'Subject');
    if (examId) await assertExists('exams', 'id', examId, 'Exam');

    const payload = {
      id: await generatedTextId('taxonomy_nodes', `${subjectId || examId || 'taxonomy'}-${name}`, 'node'),
      parent_id: parentId,
      subject_id: subjectId,
      exam_id: examId,
      name,
      node_type: nodeType,
      slug: optionalText(bodyValue(body, 'slug')),
      display_order: number(bodyValue(body, 'displayOrder', 'display_order', 0)),
    };

    const { data, error: dbError } = await supabaseAdmin
      .from('taxonomy_nodes')
      .insert(payload)
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(res, { node: mapTaxonomyNode(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_taxonomy_create_error');
  }
});

app.patch('/api/admin/taxonomy/:id', adminAuth, async (req, res) => {
  try {
    const current = await assertExists('taxonomy_nodes', 'id', req.params.id, 'Taxonomy node');

    const body = req.body || {};
    const update = {};

    if (
      body.name !== undefined ||
      body.examName !== undefined ||
      body.exam_name !== undefined
    ) {
      const name = body.name ?? body.examName ?? body.exam_name;
      update.name = requiredText(name, 'name');
    }
    if (body.nodeType !== undefined || body.node_type !== undefined) {
      update.node_type = requiredText(
        bodyValue(body, 'nodeType', 'node_type'),
        'nodeType'
      );
    }
    if (body.parentId !== undefined || body.parent_id !== undefined) {
      const parentId = optionalText(bodyValue(body, 'parentId', 'parent_id'));
      if (parentId) {
        if (parentId === req.params.id) {
          const err = new Error('A taxonomy node cannot be its own parent.');
          err.status = 400;
          err.code = 'invalid_parent';
          throw err;
        }
        await assertExists('taxonomy_nodes', 'id', parentId, 'Parent taxonomy node');
      }
      update.parent_id = parentId;
    }
    if (body.subjectId !== undefined || body.subject_id !== undefined) {
      const subjectId = optionalText(bodyValue(body, 'subjectId', 'subject_id'));
      if (subjectId) await assertExists('subjects', 'id', subjectId, 'Subject');
      update.subject_id = subjectId;
    }
    if (body.examId !== undefined || body.exam_id !== undefined) {
      const examId = optionalText(bodyValue(body, 'examId', 'exam_id'));
      if (examId) await assertExists('exams', 'id', examId, 'Exam');
      update.exam_id = examId;
    }

    const effectiveTaxonomyExamId =
      update.exam_id !== undefined ? update.exam_id : current.exam_id;
    const effectiveTaxonomySubjectId =
      update.subject_id !== undefined ? update.subject_id : current.subject_id;

    await validateSubjectExamRelation(
      effectiveTaxonomySubjectId,
      effectiveTaxonomyExamId
    );
    await validateTopicRelations(
      req.params.id,
      effectiveTaxonomyExamId,
      effectiveTaxonomySubjectId
    );

    if (body.slug !== undefined) update.slug = optionalText(body.slug);
    if (body.displayOrder !== undefined || body.display_order !== undefined) {
      update.display_order = number(bodyValue(body, 'displayOrder', 'display_order', 0));
    }

    ensureNonEmptyUpdate(update);

    const { data, error: dbError } = await supabaseAdmin
      .from('taxonomy_nodes')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Taxonomy node');

    return response(res, { node: mapTaxonomyNode(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_taxonomy_update_error');
  }
});

app.delete('/api/admin/taxonomy/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('taxonomy_nodes', 'id', req.params.id, 'Taxonomy node');

    const { error: dbError } = await supabaseAdmin
      .from('taxonomy_nodes')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_taxonomy_delete_error');
  }
});

// =========================================================
// ADMIN - SETS
// =========================================================

app.get('/api/admin/sets', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('sets')
      .select('*')
      .order('created_at', { ascending: false });

    const examId = req.query.examId || req.query.exam_id;
    const subjectId = req.query.subjectId || req.query.subject_id;
    const setType = req.query.setType || req.query.set_type;

    if (examId) query = query.eq('exam_id', examId);
    if (subjectId) query = query.eq('subject_id', subjectId);
    if (setType) query = query.eq('set_type', setType);
    if (req.query.published !== undefined) {
      query = query.eq('is_published', String(req.query.published) === 'true');
    }

    const { data, error: dbError } = await query;
    if (dbError) throw dbError;

    return response(res, {
      sets: (data || []).map(mapSet),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_sets_error', 500);
  }
});

app.get('/api/admin/sets/:id', adminAuth, async (req, res) => {
  try {
    const { data: set, error: setError } = await supabaseAdmin
      .from('sets')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (setError) throw setError;
    if (!set) return error(res, 404, 'Set not found.', 'set_not_found');

    const { data: rows, error: questionError } = await supabaseAdmin
      .from('set_questions')
      .select(`
        set_id,
        question_id,
        position,
        question:questions(*)
      `)
      .eq('set_id', req.params.id)
      .order('position', { ascending: true });

    if (questionError) throw questionError;

    const questionRows = (rows || []).filter((row) => row.question);
    const questionIds = questionRows.map((row) => row.question_id);
    const questionMaps = await loadQuestionMappings(questionIds);

    return response(res, {
      set: mapSet(set),
      questions: questionRows.map((row) => ({
        setId: row.set_id,
        questionId: row.question_id,
        position: row.position,
        question: row.question
          ? mapQuestionAdminWithMappings(row.question, questionMaps)
          : null,
      })),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_set_get_error', 500);
  }
});

app.post('/api/admin/sets', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const payload = setPayload(body);
    const id =
      customRecordId(bodyValue(body, 'id'), 'Set ID') ||
      (await generatedTextId('sets', `${payload.exam_id}-${payload.name}${payload.year ? '-' + payload.year : ''}`, 'set'));
    await assertIdFree('sets', id, 'Set ID');

    const exam = await assertExists('exams', 'id', payload.exam_id, 'Exam');
    if (!payload.exam_name) payload.exam_name = exam.name;
    await validateSubjectExamRelation(payload.subject_id, payload.exam_id);

    const { data, error: dbError } = await supabaseAdmin
      .from('sets')
      .insert({
        id,
        ...payload,
      })
      .select('*')
      .single();

    if (dbError) throw dbError;

    try {
      if (Array.isArray(body.questionIds)) {
        await replaceSetQuestions(id, body.questionIds);
        await refreshSetCount(id);
      } else {
        await refreshExamCounts([payload.exam_id]);
      }
    } catch (e) {
      await supabaseAdmin.from('set_questions').delete().eq('set_id', id);
      await supabaseAdmin.from('sets').delete().eq('id', id);
      throw e;
    }

    const { data: freshSet, error: freshError } = await supabaseAdmin
      .from('sets')
      .select('*')
      .eq('id', id)
      .single();

    if (freshError) throw freshError;

    return response(res, { set: mapSet(freshSet) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_set_create_error');
  }
});

app.patch('/api/admin/sets/:id', adminAuth, async (req, res) => {
  try {
    let current = await assertExists('sets', 'id', req.params.id, 'Set');
    const body = req.body || {};
    const update = {};
    let setId = req.params.id;

    const wantedSetId = customRecordId(bodyValue(body, 'newId', 'new_id'), 'Set ID');
    if (wantedSetId && wantedSetId !== setId) {
      setId = await renameRecordId('sets', setId, wantedSetId, 'Set ID');
      res.locals.auditEntityId = setId;
    }

    if (
      body.name !== undefined ||
      body.examName !== undefined ||
      body.exam_name !== undefined
    ) {
      const name = body.name ?? body.examName ?? body.exam_name;
      update.name = requiredText(name, 'name');
    }
    if (body.examId !== undefined || body.exam_id !== undefined) {
      const examId = requiredText(bodyValue(body, 'examId', 'exam_id'), 'examId');
      const exam = await assertExists('exams', 'id', examId, 'Exam');
      update.exam_id = examId;
      update.exam_name = exam.name;
    } else if (body.examName !== undefined || body.exam_name !== undefined) {
      update.exam_name = optionalText(bodyValue(body, 'examName', 'exam_name'));
    }
    if (body.subjectId !== undefined || body.subject_id !== undefined) {
      const subjectId = optionalText(bodyValue(body, 'subjectId', 'subject_id'));
      update.subject_id = subjectId;
    }

    const effectiveExamId = update.exam_id || current.exam_id;
    const effectiveSubjectId =
      update.subject_id !== undefined ? update.subject_id : current.subject_id;
    await validateSubjectExamRelation(effectiveSubjectId, effectiveExamId);

    if (body.setType !== undefined || body.set_type !== undefined) {
      update.set_type = String(bodyValue(body, 'setType', 'set_type'));
    }
    if (body.year !== undefined) update.year = nullableNumber(body.year);
    if (String(update.set_type ?? current.set_type ?? '').toUpperCase() === 'MOCK') {
      update.year = null; // mock sets never have a year
    }
    if (body.isFree !== undefined || body.is_free !== undefined) {
      update.is_free = parseBoolean(bodyValue(body, 'isFree', 'is_free'));
    }
    if (body.isPublished !== undefined || body.is_published !== undefined) {
      update.is_published = parseBoolean(bodyValue(body, 'isPublished', 'is_published'));
    }
    if (body.accessStatus !== undefined || body.access_status !== undefined) {
      update.access_status = String(bodyValue(body, 'accessStatus', 'access_status'));
    }

    const hasQuestionIds = Array.isArray(body.questionIds);

    if (Object.keys(update).length) {
      update.updated_at = now();
      const { error: dbError } = await supabaseAdmin
        .from('sets')
        .update(update)
        .eq('id', setId);

      if (dbError) throw dbError;
    }

    if (hasQuestionIds) {
      await replaceSetQuestions(setId, body.questionIds);
    }

    if (!Object.keys(update).length && !hasQuestionIds && !(wantedSetId && wantedSetId === setId)) {
      ensureNonEmptyUpdate(update);
    }

    const examIds = [current.exam_id];
    if (update.exam_id) examIds.push(update.exam_id);

    await refreshSetCount(setId);
    await refreshExamCounts(examIds);

    const { data, error: dbError } = await supabaseAdmin
      .from('sets')
      .select('*')
      .eq('id', setId)
      .single();

    if (dbError) throw dbError;

    return response(res, { set: mapSet(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_set_update_error');
  }
});

app.delete('/api/admin/sets/:id', adminAuth, async (req, res) => {
  try {
    const current = await assertExists('sets', 'id', req.params.id, 'Set');

    const { error: dbError } = await supabaseAdmin
      .from('sets')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    await refreshExamCounts([current.exam_id]);

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_set_delete_error');
  }
});

// =========================================================
// ADMIN - QUESTIONS
// =========================================================


app.get('/api/admin/questions', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('questions')
      .select('*')
      .order('created_at', { ascending: false });

    const examId       = req.query.examId || req.query.exam_id;
    const subjectId    = req.query.subjectId || req.query.subject_id;
    const topicId      = req.query.topicId || req.query.topic_id;
    const difficulty   = req.query.difficulty;
    const questionType = req.query.questionType || req.query.question_type;

    // Many-to-many filters: query mapping tables first
    if (examId || subjectId || topicId) {
      let qids = null;

      if (examId) {
        const { data, error } = await supabaseAdmin
          .from('question_exams').select('question_id').eq('exam_id', examId);
        if (error) throw error;
        qids = (data || []).map(r => r.question_id);
      }
      if (subjectId) {
        const { data, error } = await supabaseAdmin
          .from('question_subjects').select('question_id').eq('subject_id', subjectId);
        if (error) throw error;
        const ids = (data || []).map(r => r.question_id);
        qids = qids ? qids.filter(x => ids.includes(x)) : ids;
      }
      if (topicId) {
        const { data, error } = await supabaseAdmin
          .from('question_topics').select('question_id').eq('topic_id', topicId);
        if (error) throw error;
        const ids = (data || []).map(r => r.question_id);
        qids = qids ? qids.filter(x => ids.includes(x)) : ids;
      }

      if (!qids || !qids.length) {
        return response(res, { questions: [] });
      }
      query = query.in('id', qids);
    }

    if (difficulty !== undefined) query = query.eq('difficulty', number(difficulty));
    if (questionType) query = query.eq('question_type', questionType);

    if (req.query.search) {
      query = query.ilike('stem', `%${String(req.query.search)}%`);
    }

    const limit = Math.min(Math.max(number(req.query.limit, 50), 1), 200);
    query = query.limit(limit);

    const { data, error: dbError } = await query;
    if (dbError) throw dbError;

    const ids = (data || []).map(r => r.id);
    const maps = await loadQuestionMappings(ids);
    maps.sets = await loadQuestionSets(ids);

    return response(res, {
      questions: (data || []).map(r => mapQuestionAdminWithMappings(r, maps)),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_questions_error', 500);
  }
});


app.get('/api/admin/questions/:id', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('questions').select('*').eq('id', req.params.id).maybeSingle();

    if (dbError) throw dbError;
    if (!data) return error(res, 404, 'Question not found.', 'question_not_found');

    const maps = await loadQuestionMappings([data.id]);
    maps.sets = await loadQuestionSets([data.id]);
    return response(res, { question: mapQuestionAdminWithMappings(data, maps) });
  } catch (e) {
    return adminFail(res, e, 'admin_question_get_error', 500);
  }
});


// Creates one live question (with mappings, sets and counts). Used by the
// create endpoint and when a draft question is uploaded.
async function createQuestionFromBody(body = {}) {
  {
    const payload = questionPayload(body);

    const examIds    = pickIds(body, 'examIds',    'examId');
    const subjectIds = pickIds(body, 'subjectIds', 'subjectId');
    const topicIds   = pickIds(body, 'topicIds',   'topicId');
    const setIds = [...new Set([...(Array.isArray(body.setIds) ? body.setIds : []), ...(body.sourceSetId ? [body.sourceSetId] : [])].filter(Boolean).map(String))];

    // Legacy single-value columns
    payload.exam_id    = examIds[0]    || null;
    payload.subject_id = subjectIds[0] || null;
    payload.topic_id   = topicIds[0]   || null;

    if (payload.exam_id) {
      const exam = await assertExists('exams', 'id', payload.exam_id, 'Exam');
      payload.exam_name = exam.name;
    } else if (payload.exam_name === undefined) {
      payload.exam_name = null;
    }

    // Validate all selected IDs exist
    for (const id of examIds)    await assertExists('exams',          'id', id, 'Exam');
    for (const id of subjectIds) await assertExists('subjects',       'id', id, 'Subject');
    for (const id of topicIds)   await assertExists('taxonomy_nodes', 'id', id, 'Topic');

    // Validate the complete many-to-many selection as sets.
    await validateQuestionMappingRelations(examIds, subjectIds, topicIds);

    // Insert question
    const { data, error: dbError } = await supabaseAdmin
      .from('questions')
      .insert(payload)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Question');

    // Write mapping tables
    if (examIds.length || subjectIds.length || topicIds.length) {
      try {
        await replaceQuestionMappings(data.id, { examIds, subjectIds, topicIds });
      } catch (mapErr) {
        await supabaseAdmin.from('questions').delete().eq('id', data.id);
        throw mapErr;
      }
    }

    // Link selected sets. The set list is also returned on question edit/view.
    if (setIds.length) {
      await replaceQuestionSets(data.id, setIds);
    }

    // sourceSetId linking + counts refresh
    try {
      if (body.sourceSetId) {
        const sourceSetId = String(body.sourceSetId);
        await assertExists('sets', 'id', sourceSetId, 'Set');

        const { data: last, error: lastError } = await supabaseAdmin
          .from('set_questions')
          .select('position')
          .eq('set_id', sourceSetId)
          .order('position', { ascending: false })
          .limit(1)
          .maybeSingle();
        if (lastError) throw lastError;

        const { error: linkError } = await supabaseAdmin
          .from('set_questions')
          .upsert(
            {
              set_id: sourceSetId,
              question_id: data.id,
              position: Number(last?.position || 0) + 1,
            },
            { onConflict: 'set_id,question_id' }
          );
        if (linkError) throw linkError;

        await refreshSetCount(sourceSetId);
      }

      await refreshSubjectCounts(subjectIds);
      await refreshExamCounts(examIds);
    } catch (e) {
      await supabaseAdmin.from('set_questions').delete().eq('question_id', data.id);
      await supabaseAdmin.from('question_exams').delete().eq('question_id', data.id);
      await supabaseAdmin.from('question_subjects').delete().eq('question_id', data.id);
      await supabaseAdmin.from('question_topics').delete().eq('question_id', data.id);
      await supabaseAdmin.from('questions').delete().eq('id', data.id);
      throw e;
    }

    let maps = { exams: {}, subjects: {}, topics: {}, sets: {} };
    try {
      maps = await loadQuestionMappings([data.id]);
      maps.sets = await loadQuestionSets([data.id]);
    } catch (_) {}

    return mapQuestionAdminWithMappings(data, maps);
  }
}

app.post('/api/admin/questions', adminAuth, async (req, res) => {
  try {
    const question = await createQuestionFromBody(req.body || {});
    return response(res, { question }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_question_create_error');
  }
});


// Creates many live questions in one insert (mappings, sets, counts; rolls back on failure).
async function bulkCreateQuestions(items) {
  {
    // ---- Build payloads (is_active default handled by questionPayload) ----
    const payloads = items.map(questionPayload);

    // ---- Normalize legacy columns from the first selected mapping ----
    // Mapping tables are the source of truth; legacy columns remain only for
    // older API consumers and old queries.
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i] || {};
      const examIdsForItem = pickIds(item, 'examIds', 'examId');
      const subjectIdsForItem = pickIds(item, 'subjectIds', 'subjectId');
      const topicIdsForItem = pickIds(item, 'topicIds', 'topicId');

      payloads[i].exam_id = examIdsForItem[0] || null;
      payloads[i].subject_id = subjectIdsForItem[0] || null;
      payloads[i].topic_id = topicIdsForItem[0] || null;

      if (examIdsForItem.length) {
        const exam = await assertExists('exams', 'id', examIdsForItem[0], 'Exam');
        payloads[i].exam_name = exam.name;
      }
    }

    // Validate every selected mapping, not only the first legacy value.
    for (const item of items) {
      for (const examId of pickIds(item, 'examIds', 'examId')) {
        await assertExists('exams', 'id', examId, 'Exam');
      }
      for (const subjectId of pickIds(item, 'subjectIds', 'subjectId')) {
        await assertExists('subjects', 'id', subjectId, 'Subject');
      }
      for (const topicId of pickIds(item, 'topicIds', 'topicId')) {
        await assertExists('taxonomy_nodes', 'id', topicId, 'Topic');
      }
    }

    for (const item of items) {
      await validateQuestionMappingRelations(
        pickIds(item, 'examIds', 'examId'),
        pickIds(item, 'subjectIds', 'subjectId'),
        pickIds(item, 'topicIds', 'topicId')
      );
    }

    // ---- Insert questions ----
    const { data, error: dbError } = await supabaseAdmin
      .from('questions')
      .insert(payloads)
      .select('*');

    if (dbError) throw dbError;

    if (!data || !data.length) {
      const err = new Error('Questions were inserted but no rows were returned.');
      err.status = 500;
      err.code = 'bulk_question_create_return_missing';
      throw err;
    }

    // ---- Build questionId -> row map (order-safe, uses text question_id) ----
    // Supabase usually returns same order as insert, but map by question_id to be safe.
    const rowByQuestionId = new Map(
      (data || []).map((row) => [String(row.question_id), row])
    );

    const resolveRow = (item, idx) => {
      const qid = item?.questionId ?? item?.question_id;
      if (qid && rowByQuestionId.has(String(qid))) {
        return rowByQuestionId.get(String(qid));
      }
      return data[idx]; // fallback to positional
    };

    // ---- Write mapping tables ----
    const mappingJobs = [];
    items.forEach((item, idx) => {
      const row = resolveRow(item, idx);
      if (!row) return;

      const mExamIds    = pickIds(item, 'examIds',    'examId');
      const mSubjectIds = pickIds(item, 'subjectIds', 'subjectId');
      const mTopicIds   = pickIds(item, 'topicIds',   'topicId');

      // Sets are many-to-many too. They are written after the question's
      // exam mappings exist so set/exam compatibility can be validated.

      if (mExamIds.length) {
        mappingJobs.push(
          supabaseAdmin.from('question_exams').insert(
            mExamIds.map((exam_id) => ({ question_id: row.id, exam_id }))
          )
        );
      }
      if (mSubjectIds.length) {
        mappingJobs.push(
          supabaseAdmin.from('question_subjects').insert(
            mSubjectIds.map((subject_id) => ({ question_id: row.id, subject_id }))
          )
        );
      }
      if (mTopicIds.length) {
        mappingJobs.push(
          supabaseAdmin.from('question_topics').insert(
            mTopicIds.map((topic_id) => ({ question_id: row.id, topic_id }))
          )
        );
      }
    });

    if (mappingJobs.length) {
      const mapResults = await Promise.all(mappingJobs);
      const mapError = mapResults.find((r) => r && r.error);
      if (mapError) throw mapError.error;
    }

    // ---- Write Set mappings too ----
    // Accept both the new plural `setIds` and the importer's legacy
    // `sourceSetId`. A question can belong to multiple sets.
    try {
      for (let idx = 0; idx < items.length; idx += 1) {
        const item = items[idx] || {};
        const row = resolveRow(item, idx);
        if (!row) continue;
        const itemSetIds = pickIds(item, 'setIds', 'sourceSetId');
        if (itemSetIds.length) {
          await replaceQuestionSets(row.id, itemSetIds);
        }
      }
    } catch (setMappingError) {
      const insertedIds = data.map((row) => row.id).filter(Boolean);
      if (insertedIds.length) {
        await supabaseAdmin.from('set_questions').delete().in('question_id', insertedIds);
      }
      throw setMappingError;
    }

    // ---- Refresh counts (rollback questions + mappings on failure) ----
    // Bulk requests can contain different mappings per question. Build the
    // complete unique set of affected exam/subject ids instead of referring
    // to variables from a single-question request.
    const bulkExamIds = [...new Set(items.flatMap((item) => pickIds(item, 'examIds', 'examId')))];
    const bulkSubjectIds = [...new Set(items.flatMap((item) => pickIds(item, 'subjectIds', 'subjectId')))];
    try {
      await refreshSubjectCounts(bulkSubjectIds);
      await refreshExamCounts(bulkExamIds);
    } catch (e) {
      const insertedIds = data.map((row) => row.id).filter(Boolean);
      if (insertedIds.length) {
        // rollback mappings first (FK safe), then questions
        await supabaseAdmin.from('question_exams').delete().in('question_id', insertedIds);
        await supabaseAdmin.from('question_subjects').delete().in('question_id', insertedIds);
        await supabaseAdmin.from('question_topics').delete().in('question_id', insertedIds);
        await supabaseAdmin.from('set_questions').delete().in('question_id', insertedIds);
        await supabaseAdmin.from('questions').delete().in('id', insertedIds);
      }
      throw e;
    }

    // ---- Load mappings once for all inserted rows ----
    const insertedIds = data.map((row) => row.id).filter(Boolean);
    let maps = { exams: {}, subjects: {}, topics: {}, sets: {} };
    try {
      maps = await loadQuestionMappings(insertedIds);
      maps.sets = await loadQuestionSets(insertedIds);
    } catch (_) {}

    return { count: data.length, questions: data.map((row) => mapQuestionAdminWithMappings(row, maps)) };
  }
}

app.post('/api/admin/questions/bulk', adminAuth, async (req, res) => {
  try {
    const items = Array.isArray(req.body)
      ? req.body
      : (Array.isArray(req.body?.questions) ? req.body.questions : []);

    if (!items.length) {
      return error(res, 400, 'questions array is required.', 'questions_required');
    }

    if (items.length > 500) {
      return error(res, 400, 'Maximum 500 questions per request.', 'bulk_limit');
    }

    const result = await bulkCreateQuestions(items);
    return response(res, result, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_questions_bulk_create_error');
  }
});


app.patch('/api/admin/questions/:id', adminAuth, async (req, res) => {
  try {
    const { data: current, error: currentError } = await supabaseAdmin
      .from('questions')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (currentError) throw currentError;
    if (!current) return error(res, 404, 'Question not found.', 'question_not_found');

    const body = req.body || {};
    const update = {};

    // ---- ADDITION A: read multi-select ids (safe, singular bhi accept) ----
    const examIds    = pickIds(body, 'examIds',    'examId');
    const subjectIds = pickIds(body, 'subjectIds', 'subjectId');
    const topicIds   = pickIds(body, 'topicIds',   'topicId');
    const setIds = body.setIds !== undefined ? [...new Set((Array.isArray(body.setIds) ? body.setIds : []).filter(Boolean).map(String))] : undefined;

    const touchedMappings =
      body.examIds !== undefined ||
      body.exam_id !== undefined ||
      body.examId !== undefined ||
      body.subjectIds !== undefined ||
      body.subject_id !== undefined ||
      body.subjectId !== undefined ||
      body.topicIds !== undefined ||
      body.topic_id !== undefined ||
      body.topicId !== undefined;

    const touchedSets = setIds !== undefined || body.sourceSetId !== undefined;

    // ---- Existing field updates (unchanged) ----
    if (body.questionId !== undefined || body.question_id !== undefined) {
      update.question_id = requiredText(
        bodyValue(body, 'questionId', 'question_id'),
        'questionId'
      );
    }
    if (body.stem !== undefined) update.stem = requiredText(body.stem, 'stem');
    if (body.questionType !== undefined || body.question_type !== undefined) {
      update.question_type = String(bodyValue(body, 'questionType', 'question_type'));
    }
    if (body.difficulty !== undefined) update.difficulty = nullableNumber(body.difficulty, 1);
    if (body.sourceYear !== undefined || body.source_year !== undefined) {
      update.source_year = nullableNumber(bodyValue(body, 'sourceYear', 'source_year'));
    }

    // Exam legacy single-value sync
    if (body.examId !== undefined || body.exam_id !== undefined) {
      const examId = optionalText(bodyValue(body, 'examId', 'exam_id'));
      if (examId) {
        const exam = await assertExists('exams', 'id', examId, 'Exam');
        update.exam_name = exam.name;
      } else {
        update.exam_name = null;
      }
      update.exam_id = examId;
    } else if (body.examName !== undefined || body.exam_name !== undefined) {
      update.exam_name = optionalText(bodyValue(body, 'examName', 'exam_name'));
    }

    // Fallback: agar frontend ne examIds diya par examId nahi, to legacy exam_id ko first se sync karo
    if (
      touchedMappings &&
      body.examId === undefined &&
      body.exam_id === undefined
    ) {
      if (body.examIds !== undefined) {
        update.exam_id = examIds[0] || null;
        if (update.exam_id) {
          const exam = await assertExists('exams', 'id', update.exam_id, 'Exam');
          update.exam_name = exam.name;
        } else {
          update.exam_name = null;
        }
      }
    }

    if (body.subjectId !== undefined || body.subject_id !== undefined) {
      const subjectId = optionalText(bodyValue(body, 'subjectId', 'subject_id'));
      if (subjectId) await assertExists('subjects', 'id', subjectId, 'Subject');
      update.subject_id = subjectId;
    } else if (touchedMappings && body.subjectIds !== undefined) {
      update.subject_id = subjectIds[0] || null;
    }

    if (body.topicId !== undefined || body.topic_id !== undefined) {
      const topicId = optionalText(bodyValue(body, 'topicId', 'topic_id'));
      if (topicId) await assertExists('taxonomy_nodes', 'id', topicId, 'Topic');
      update.topic_id = topicId;
    } else if (touchedMappings && body.topicIds !== undefined) {
      update.topic_id = topicIds[0] || null;
    }

    if (body.options !== undefined) update.options = body.options;
    if (body.correctOption !== undefined || body.correct_option !== undefined) {
      update.correct_option = optionalText(
        bodyValue(body, 'correctOption', 'correct_option')
      );
    }
    if (body.explanation !== undefined) update.explanation = optionalText(body.explanation);

    if (body.imageUrl !== undefined || body.image_url !== undefined) {
      const imageUrl = optionalText(bodyValue(body, 'imageUrl', 'image_url'));
      update.image_url = imageUrl;
      if (body.hasImage === undefined && body.has_image === undefined) {
        update.has_image = Boolean(imageUrl);
      }
    }
    if (body.hasImage !== undefined || body.has_image !== undefined) {
      update.has_image = parseBoolean(bodyValue(body, 'hasImage', 'has_image'));
    }

    // ---- ADDITION B: is_active update ----
    if (body.isActive !== undefined || body.is_active !== undefined) {
      const val = body.isActive !== undefined ? body.isActive : body.is_active;
      update.is_active = val === true || val === "true" || val === 1 || val === "1";
    }

    // Validate mappings whenever the request changes either the legacy or
    // plural mapping fields. Never compare only one exam_id/subject_id pair.
    if (touchedMappings) {
      await validateQuestionMappingRelations(examIds, subjectIds, topicIds);
    } else {
      const effectiveExamId =
        update.exam_id !== undefined ? update.exam_id : current.exam_id;
      const effectiveSubjectId =
        update.subject_id !== undefined ? update.subject_id : current.subject_id;
      const effectiveTopicId =
        update.topic_id !== undefined ? update.topic_id : current.topic_id;

      await validateQuestionMappingRelations(
        effectiveExamId ? [effectiveExamId] : [],
        effectiveSubjectId ? [effectiveSubjectId] : [],
        effectiveTopicId ? [effectiveTopicId] : []
      );
    }

    // A question may be edited only to change its set memberships. In that
    // case there is no columns update required on `questions` itself.
    const hasQuestionColumnUpdate = Object.keys(update).length > 0;
    if (hasQuestionColumnUpdate) ensureNonEmptyUpdate(update);

    const nextQuestionType = update.question_type || current.question_type;
    const nextCorrectOption =
      update.correct_option !== undefined
        ? update.correct_option
        : current.correct_option;

    if (
      String(nextQuestionType).toUpperCase() === 'MCQ' &&
      !nextCorrectOption
    ) {
      return error(
        res, 400,
        'correctOption is required for MCQ questions.',
        'missing_correct_option'
      );
    }

    const nextOptions =
      update.options !== undefined ? update.options : current.options;

    if (String(nextQuestionType).toUpperCase() === 'MCQ') {
      const invalidOptions =
        nextOptions === null ||
        typeof nextOptions !== 'object' ||
        (Array.isArray(nextOptions) && nextOptions.length === 0) ||
        (!Array.isArray(nextOptions) && Object.keys(nextOptions).length === 0);

      if (invalidOptions) {
        return error(
          res, 400,
          'options must be a non-empty JSON object/array for MCQ questions.',
          'invalid_options'
        );
      }
    }

    let data = current;
    if (hasQuestionColumnUpdate) {
      update.updated_at = now();

      // ---- DB update ----
      const { data: updated, error: dbError } = await supabaseAdmin
        .from('questions')
        .update(update)
        .eq('id', req.params.id)
        .select('*')
        .limit(1)
        .maybeSingle();

      if (dbError) throw dbError;
      requireUpdatedRow(updated, 'Question');
      data = updated;
    }

    // ---- ADDITION C: replace mappings if touched ----
    if (touchedMappings) {
      try {
        await replaceQuestionMappings(req.params.id, {
          examIds,
          subjectIds,
          topicIds,
        });
      } catch (mapErr) {
        // Best-effort rollback: restore legacy single-value fields from `current`
        await supabaseAdmin
          .from('questions')
          .update({
            exam_id: current.exam_id,
            exam_name: current.exam_name,
            subject_id: current.subject_id,
            topic_id: current.topic_id,
          })
          .eq('id', req.params.id);
        throw mapErr;
      }
    }

    if (touchedSets) {
      const desiredSetIds = setIds !== undefined ? setIds : (body.sourceSetId ? [String(body.sourceSetId)] : []);
      await replaceQuestionSets(req.params.id, desiredSetIds);
    }

    await refreshSubjectCounts([current.subject_id, data.subject_id, ...subjectIds]);
    await refreshExamCounts([current.exam_id, data.exam_id, ...examIds]);

    // ---- Return with mappings (safe fallback) ----
    let maps = { exams: {}, subjects: {}, topics: {}, sets: {} };
    try {
      maps = await loadQuestionMappings([data.id]);
      maps.sets = await loadQuestionSets([data.id]);
    } catch (_) {}

    return response(res, {
      question: mapQuestionAdminWithMappings(data, maps),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_question_update_error');
  }
});


app.delete('/api/admin/questions/:id', adminAuth, async (req, res) => {
  try {
    const { data: current, error: currentError } = await supabaseAdmin
      .from('questions')
      .select('id,exam_id,subject_id')
      .eq('id', req.params.id)
      .maybeSingle();

    if (currentError) throw currentError;
    if (!current) return error(res, 404, 'Question not found.', 'question_not_found');

    const [oldExamMap, oldSubjectMap] = await Promise.all([
      supabaseAdmin.from('question_exams').select('exam_id').eq('question_id', req.params.id),
      supabaseAdmin.from('question_subjects').select('subject_id').eq('question_id', req.params.id),
    ]);
    if (oldExamMap.error) throw oldExamMap.error;
    if (oldSubjectMap.error) throw oldSubjectMap.error;

    const oldExamIds = (oldExamMap.data || []).map((x) => x.exam_id);
    const oldSubjectIds = (oldSubjectMap.data || []).map((x) => x.subject_id);

    const { error: dbError } = await supabaseAdmin
      .from('questions')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    await refreshSubjectCounts([current.subject_id, ...oldSubjectIds]);
    await refreshExamCounts([current.exam_id, ...oldExamIds]);

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_question_delete_error');
  }
});

// =========================================================
// ADMIN - SET QUESTIONS
// =========================================================

app.get('/api/admin/sets/:setId/questions', adminAuth, async (req, res) => {
  try {
    await assertExists('sets', 'id', req.params.setId, 'Set');

    const { data, error: dbError } = await supabaseAdmin
      .from('set_questions')
      .select(`
        set_id,
        question_id,
        position,
        question:questions(*)
      `)
      .eq('set_id', req.params.setId)
      .order('position', { ascending: true });

    if (dbError) throw dbError;

    const questionRows = (data || []).filter((row) => row.question);
    const questionIds = questionRows.map((row) => row.question_id);
    const questionMaps = await loadQuestionMappings(questionIds);

    return response(res, {
      questions: questionRows.map((row) => ({
        setId: row.set_id,
        questionId: row.question_id,
        position: row.position,
        question: row.question
          ? mapQuestionAdminWithMappings(row.question, questionMaps)
          : null,
      })),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_set_questions_error', 500);
  }
});

app.post('/api/admin/sets/:setId/questions', adminAuth, async (req, res) => {
  try {
    const set = await assertExists('sets', 'id', req.params.setId, 'Set');

    const body = req.body || {};
    const questionId = requiredText(
      bodyValue(body, 'questionId', 'question_id'),
      'questionId'
    );

    const question = await assertExists('questions', 'id', questionId, 'Question');

    // A question can belong to multiple exams. The set is compatible when
    // the set exam exists in the question_exams mapping. Legacy exam_id is
    // only used as a fallback for questions not yet backfilled.
    const { data: mappedExams, error: mappedExamError } = await supabaseAdmin
      .from('question_exams')
      .select('exam_id')
      .eq('question_id', questionId);

    if (mappedExamError) throw mappedExamError;

    const questionExamIds = (mappedExams || []).map((row) => String(row.exam_id));
    const examCompatible = questionExamIds.length
      ? questionExamIds.includes(String(set.exam_id))
      : (!question.exam_id || String(question.exam_id) === String(set.exam_id));

    if (!examCompatible) {
      return error(
        res,
        400,
        'Question is not mapped to the exam of this set.',
        'question_exam_mismatch'
      );
    }

    let position = optionalPositiveInt(
      bodyValue(body, 'position')
    );

    if (!position) {
      const { data: last, error: lastError } = await supabaseAdmin
        .from('set_questions')
        .select('position')
        .eq('set_id', req.params.setId)
        .order('position', { ascending: false })
        .limit(1)
        .maybeSingle();

      if (lastError) throw lastError;
      position = Number(last?.position || 0) + 1;
    }

    const { data, error: dbError } = await supabaseAdmin
      .from('set_questions')
      .upsert(
        {
          set_id: req.params.setId,
          question_id: questionId,
          position,
        },
        { onConflict: 'set_id,question_id' }
      )
      .select('*')
      .single();

    if (dbError) throw dbError;

    await refreshSetCount(req.params.setId);

    return response(res, { setQuestion: data });
  } catch (e) {
    return adminFail(res, e, 'admin_set_question_add_error');
  }
});

app.post('/api/admin/sets/:setId/questions/bulk', adminAuth, async (req, res) => {
  try {
    const set = await assertExists('sets', 'id', req.params.setId, 'Set');

    const items = Array.isArray(req.body)
      ? req.body
      : (Array.isArray(req.body?.questions) ? req.body.questions : []);

    if (!items.length) {
      return error(res, 400, 'questions array is required.', 'questions_required');
    }

    const questionIds = items.map((item) =>
      requiredText(
        bodyValue(item, 'questionId', 'question_id'),
        'questionId'
      )
    );

    const positions = items.map((item, index) =>
      positiveInt(bodyValue(item, 'position'), index + 1)
    );

    if (new Set(questionIds).size !== questionIds.length) {
      return error(res, 400, 'Duplicate questionId values are not allowed.', 'duplicate_questions');
    }

    if (new Set(positions).size !== positions.length) {
      return error(res, 400, 'Duplicate positions are not allowed.', 'duplicate_positions');
    }

    const { data: questions, error: questionError } = await supabaseAdmin
      .from('questions')
      .select('id,exam_id')
      .in('id', questionIds);

    if (questionError) throw questionError;

    const found = new Set((questions || []).map((q) => q.id));
    const missing = questionIds.filter((id) => !found.has(id));
    if (missing.length) {
      const err = new Error(`Question(s) not found: ${missing.join(', ')}`);
      err.status = 404;
      err.code = 'questions_not_found';
      throw err;
    }

    const { data: mappedExams, error: mappedExamError } = await supabaseAdmin
      .from('question_exams')
      .select('question_id,exam_id')
      .in('question_id', questionIds);

    if (mappedExamError) throw mappedExamError;

    const examsByQuestion = new Map();
    for (const row of mappedExams || []) {
      const list = examsByQuestion.get(row.question_id) || [];
      list.push(String(row.exam_id));
      examsByQuestion.set(row.question_id, list);
    }

    const mismatched = (questions || [])
      .filter((q) => {
        const mapped = examsByQuestion.get(q.id) || [];
        return mapped.length
          ? !mapped.includes(String(set.exam_id))
          : Boolean(q.exam_id && String(q.exam_id) !== String(set.exam_id));
      })
      .map((q) => q.id);

    if (mismatched.length) {
      return error(
        res,
        400,
        `Question(s) are not mapped to this set's exam: ${mismatched.join(', ')}`,
        'question_exam_mismatch'
      );
    }

    const rows = questionIds.map((questionId, index) => ({
      set_id: req.params.setId,
      question_id: questionId,
      position: positions[index],
    }));

    const { data, error: dbError } = await supabaseAdmin
      .from('set_questions')
      .upsert(
        rows,
        { onConflict: 'set_id,question_id' }
      )
      .select('*')
      .order('position', { ascending: true });

    if (dbError) throw dbError;

    await refreshSetCount(req.params.setId);

    return response(res, {
      count: data?.length || 0,
      setQuestions: data || [],
    }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_set_questions_bulk_error');
  }
});

app.put('/api/admin/sets/:setId/questions', adminAuth, async (req, res) => {
  try {
    await assertExists('sets', 'id', req.params.setId, 'Set');

    const body = req.body || {};
    const questionIds = Array.isArray(body)
      ? body
      : (Array.isArray(body.questionIds)
          ? body.questionIds
          : (Array.isArray(body.questions)
              ? body.questions.map((x) => bodyValue(x, 'questionId', 'question_id'))
              : []));

    const rows = await replaceSetQuestions(req.params.setId, questionIds);
    await refreshSetCount(req.params.setId);

    return response(res, {
      count: rows.length,
      setQuestions: rows,
    });
  } catch (e) {
    return adminFail(res, e, 'admin_set_questions_replace_error');
  }
});

app.delete('/api/admin/sets/:setId/questions/:questionId', adminAuth, async (req, res) => {
  try {
    await assertExists('sets', 'id', req.params.setId, 'Set');
    await assertExists('questions', 'id', req.params.questionId, 'Question');

    const { error: dbError } = await supabaseAdmin
      .from('set_questions')
      .delete()
      .eq('set_id', req.params.setId)
      .eq('question_id', req.params.questionId);

    if (dbError) throw dbError;

    await refreshSetCount(req.params.setId);

    return response(res, {
      deleted: true,
      setId: req.params.setId,
      questionId: req.params.questionId,
    });
  } catch (e) {
    return adminFail(res, e, 'admin_set_question_delete_error');
  }
});

// =========================================================
// ADMIN - APP CONFIG
// =========================================================

app.get('/api/admin/app-config', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('app_config')
      .select('*')
      .order('key', { ascending: true });

    if (dbError) throw dbError;

    return response(res, {
      config: data || [],
      resolved: Object.fromEntries(
        (data || []).map((row) => [row.key, row.value])
      ),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_config_error', 500);
  }
});

app.put('/api/admin/app-config/:key', adminAuth, async (req, res) => {
  try {
    const key = requiredText(req.params.key, 'key');
    const { value } = req.body || {};

    if (value === undefined) {
      return error(res, 400, 'value is required.', 'value_required');
    }

    const { data, error: dbError } = await supabaseAdmin
      .from('app_config')
      .upsert(
        {
          key,
          value,
          updated_at: now(),
        },
        { onConflict: 'key' }
      )
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(res, { config: data });
  } catch (e) {
    return adminFail(res, e, 'admin_config_update_error');
  }
});

app.delete('/api/admin/app-config/:key', adminAuth, async (req, res) => {
  try {
    const key = requiredText(req.params.key, 'key');

    const { error: dbError } = await supabaseAdmin
      .from('app_config')
      .delete()
      .eq('key', key);

    if (dbError) throw dbError;

    return response(res, { deleted: true, key });
  } catch (e) {
    return adminFail(res, e, 'admin_config_delete_error');
  }
});

// =========================================================
// ADMIN - DRAFT QUESTIONS (sql/2026-11-draft-questions.sql)
// =========================================================
// New questions (single create + bulk import) are saved here first.
// They are not visible anywhere in the app until "Upload" turns them into
// live questions through the same code the normal create/bulk endpoints use.

const DRAFT_TEXT_KEYS = ['questionId', 'stem', 'questionType', 'correctOption', 'explanation', 'imageUrl'];
const DRAFT_ID_KEYS = ['examIds', 'subjectIds', 'topicIds', 'setIds'];

function draftIdList(value) {
  const list = Array.isArray(value) ? value : value ? [value] : [];
  return [...new Set(list.map((x) => (x && typeof x === 'object' ? x.id ?? x.value : x)).filter(Boolean).map(String))];
}

// Keeps only the fields the question create endpoint understands.
function draftPayload(body = {}, base = {}) {
  const out = { ...base };
  for (const key of DRAFT_TEXT_KEYS) {
    if (body[key] !== undefined) out[key] = body[key] === null ? null : String(body[key]);
  }
  for (const key of DRAFT_ID_KEYS) {
    if (body[key] !== undefined) out[key] = draftIdList(body[key]);
  }
  // single-value legacy fields from older forms
  if (body.examId && body.examIds === undefined) out.examIds = draftIdList(body.examId);
  if (body.subjectId && body.subjectIds === undefined) out.subjectIds = draftIdList(body.subjectId);
  if (body.topicId && body.topicIds === undefined) out.topicIds = draftIdList(body.topicId);
  if (body.sourceSetId && body.setIds === undefined) out.setIds = draftIdList(body.sourceSetId);

  if (body.difficulty !== undefined) out.difficulty = body.difficulty === '' || body.difficulty === null ? 1 : Number(body.difficulty) || 1;
  if (body.sourceYear !== undefined) out.sourceYear = body.sourceYear === '' || body.sourceYear === null ? null : Number(body.sourceYear) || null;
  if (body.isActive !== undefined) out.isActive = parseBoolean(body.isActive, true);
  if (body.options !== undefined) {
    const o = body.options && typeof body.options === 'object' && !Array.isArray(body.options) ? body.options : {};
    out.options = {};
    for (const k of ['A', 'B', 'C', 'D', 'E']) {
      const v = o[k] === undefined || o[k] === null ? '' : String(o[k]);
      if (v.trim() || k !== 'E') out.options[k] = v;
    }
  }
  if (out.correctOption) out.correctOption = String(out.correctOption).trim().toUpperCase();
  if (out.imageUrl !== undefined) out.hasImage = Boolean(String(out.imageUrl || '').trim());
  if (!out.questionType) out.questionType = 'MCQ';
  if (out.isActive === undefined) out.isActive = true;
  if (out.difficulty === undefined) out.difficulty = 1;
  for (const key of DRAFT_ID_KEYS) if (!Array.isArray(out[key])) out[key] = [];
  if (out.questionId !== undefined && !String(out.questionId || '').trim()) delete out.questionId;
  return out;
}

// What still has to be fixed before a draft can be uploaded.
function draftIssues(p = {}) {
  const issues = [];
  const stem = String(p.stem || '').trim();
  if (!stem || /^Imported question \d+/i.test(stem)) issues.push('Question text missing');
  if (String(p.questionType || 'MCQ').toUpperCase() === 'MCQ') {
    const o = p.options || {};
    const filled = ['A', 'B', 'C', 'D', 'E'].filter((k) => String(o[k] || '').trim());
    if (!['A', 'B', 'C', 'D'].every((k) => filled.includes(k))) issues.push('Options A-D incomplete');
    const c = String(p.correctOption || '').trim().toUpperCase();
    if (!c || !filled.includes(c)) issues.push('Correct answer not set');
  }
  return issues;
}

function draftRow(payload, extra = {}) {
  const issues = draftIssues(payload);
  return {
    ...extra,
    payload,
    stem: String(payload.stem || '').slice(0, 2000),
    ready: issues.length === 0,
    issues,
    updated_at: now(),
  };
}

function mapDraft(row, names = {}) {
  const p = row.payload || {};
  const pick = (ids, map) => (ids || []).map((id) => map?.[id]).filter(Boolean);
  return {
    id: row.id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    source: row.source,
    sourceFile: row.source_file,
    createdByEmail: row.created_by_email,
    ready: row.ready === true,
    issues: Array.isArray(row.issues) ? row.issues : [],
    stem: p.stem || '',
    questionType: p.questionType || 'MCQ',
    options: p.options || {},
    correctOption: p.correctOption || null,
    explanation: p.explanation || null,
    difficulty: p.difficulty ?? 1,
    sourceYear: p.sourceYear ?? null,
    examIds: p.examIds || [],
    subjectIds: p.subjectIds || [],
    topicIds: p.topicIds || [],
    setIds: p.setIds || [],
    examNames: pick(p.examIds, names.exams),
    subjectNames: pick(p.subjectIds, names.subjects),
    topicNames: pick(p.topicIds, names.topics),
    setNames: pick(p.setIds, names.sets),
    payload: p,
  };
}

async function draftNames(rows) {
  const ids = { exams: new Set(), subjects: new Set(), topics: new Set(), sets: new Set() };
  for (const r of rows) {
    const p = r.payload || {};
    (p.examIds || []).forEach((x) => ids.exams.add(String(x)));
    (p.subjectIds || []).forEach((x) => ids.subjects.add(String(x)));
    (p.topicIds || []).forEach((x) => ids.topics.add(String(x)));
    (p.setIds || []).forEach((x) => ids.sets.add(String(x)));
  }
  const load = async (table, set) => {
    if (!set.size) return {};
    const { data } = await supabaseAdmin.from(table).select('id,name').in('id', [...set]);
    return Object.fromEntries((data || []).map((r) => [String(r.id), r.name]));
  };
  const [exams, subjects, topics, sets] = await Promise.all([
    load('exams', ids.exams),
    load('subjects', ids.subjects),
    load('taxonomy_nodes', ids.topics),
    load('sets', ids.sets),
  ]);
  return { exams, subjects, topics, sets };
}

function draftTableMissing(e) {
  return /draft_questions/.test(String(e?.message || '')) && /(exist|schema cache|find)/i.test(String(e?.message || ''));
}

function draftFail(res, e, code) {
  if (draftTableMissing(e)) {
    return error(res, 500, 'Draft questions table is missing. Run sql/2026-11-draft-questions.sql in Supabase.', 'draft_table_missing');
  }
  return adminFail(res, e, code);
}

// The body sent to the normal create code when a draft is uploaded.
function draftToCreateBody(payload = {}) {
  const body = { ...payload };
  if (body.options && typeof body.options === 'object') {
    const o = {};
    for (const [k, v] of Object.entries(body.options)) if (String(v || '').trim()) o[k] = String(v).trim();
    body.options = o;
  }
  if (body.correctOption) body.correctOption = String(body.correctOption).trim().toUpperCase();
  body.stem = String(body.stem || '').trim();
  return body;
}

// Uploads drafts one batch at a time. Returns { published, failed, questionIds }.
async function publishDrafts(ids) {
  const failed = [];
  const questionIds = [];
  const publishedDraftIds = [];
  const { data: rows, error: loadError } = await supabaseAdmin
    .from('draft_questions')
    .select('*')
    .in('id', ids)
    .order('created_at', { ascending: true });
  if (loadError) throw loadError;

  // 1) check each draft on its own so one bad draft does not stop the rest
  const ok = [];
  for (const row of rows || []) {
    const body = draftToCreateBody(row.payload);
    const issues = draftIssues(row.payload);
    if (issues.length) {
      failed.push({ id: row.id, stem: String(body.stem || '').slice(0, 120), error: issues.join(', ') });
      continue;
    }
    try {
      questionPayload(body);
      await validateQuestionMappingRelations(
        pickIds(body, 'examIds', 'examId'),
        pickIds(body, 'subjectIds', 'subjectId'),
        pickIds(body, 'topicIds', 'topicId')
      );
      ok.push({ row, body });
    } catch (e) {
      failed.push({ id: row.id, stem: String(body.stem || '').slice(0, 120), error: e?.message || 'Invalid question.' });
    }
  }

  // 2) fast path: one bulk insert for all valid drafts
  if (ok.length) {
    try {
      const result = await bulkCreateQuestions(ok.map((x) => x.body));
      for (const q of result.questions || []) if (q?.id) questionIds.push(String(q.id));
      publishedDraftIds.push(...ok.map((x) => x.row.id));
    } catch (_) {
      // 3) slow path: find which ones fail (e.g. a duplicate Question ID)
      for (const { row, body } of ok) {
        try {
          const q = await createQuestionFromBody(body);
          if (q?.id) questionIds.push(String(q.id));
          publishedDraftIds.push(row.id);
        } catch (e) {
          failed.push({ id: row.id, stem: String(body.stem || '').slice(0, 120), error: e?.message || 'Upload failed.' });
        }
      }
    }
  }

  if (publishedDraftIds.length) {
    const { error: delError } = await supabaseAdmin.from('draft_questions').delete().in('id', publishedDraftIds);
    if (delError) throw delError;
  }
  return { published: publishedDraftIds.length, publishedIds: publishedDraftIds, failed, questionIds };
}

app.get('/api/admin/draft-questions', adminAuth, async (req, res) => {
  try {
    const page = Math.max(1, Math.floor(number(req.query.page, 1)));
    const pageSize = Math.min(200, Math.max(1, Math.floor(number(req.query.pageSize, 25))));
    const search = String(req.query.search || '').trim();
    const source = String(req.query.source || '').trim();
    const status = String(req.query.status || '').trim();

    let query = supabaseAdmin.from('draft_questions').select('*', { count: 'exact' });
    if (search) query = query.ilike('stem', `%${search.replace(/[%_]/g, (m) => `\\${m}`)}%`);
    if (source) query = query.eq('source', source);
    if (status === 'ready') query = query.eq('ready', true);
    if (status === 'review') query = query.eq('ready', false);
    query = query.order('created_at', { ascending: false }).range((page - 1) * pageSize, page * pageSize - 1);

    const { data, count, error: dbError } = await query;
    if (dbError) throw dbError;

    const [{ count: total }, { count: readyCount }] = await Promise.all([
      supabaseAdmin.from('draft_questions').select('id', { count: 'exact', head: true }),
      supabaseAdmin.from('draft_questions').select('id', { count: 'exact', head: true }).eq('ready', true),
    ]);

    const names = await draftNames(data || []);
    return response(res, {
      drafts: (data || []).map((r) => mapDraft(r, names)),
      total: count ?? 0,
      page,
      pageSize,
      summary: { all: total ?? 0, ready: readyCount ?? 0, review: Math.max(0, (total ?? 0) - (readyCount ?? 0)) },
    });
  } catch (e) {
    return draftFail(res, e, 'admin_drafts_list_error');
  }
});

// Every draft id (oldest first) so the admin can upload/delete in batches.
app.get('/api/admin/draft-questions/ids', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin.from('draft_questions').select('id').order('created_at', { ascending: true }).limit(10000);
    if (String(req.query.status || '') === 'ready') query = query.eq('ready', true);
    const { data, error: dbError } = await query;
    if (dbError) throw dbError;
    return response(res, { ids: (data || []).map((r) => r.id) });
  } catch (e) {
    return draftFail(res, e, 'admin_drafts_ids_error');
  }
});

app.get('/api/admin/draft-questions/:id', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin.from('draft_questions').select('*').eq('id', req.params.id).maybeSingle();
    if (dbError) throw dbError;
    if (!data) return error(res, 404, 'Draft not found. It may already be uploaded or deleted.', 'draft_not_found');
    const names = await draftNames([data]);
    return response(res, { draft: mapDraft(data, names) });
  } catch (e) {
    return draftFail(res, e, 'admin_draft_get_error');
  }
});

// One question, or { questions: [...], sourceFile } from bulk import.
app.post('/api/admin/draft-questions', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const many = Array.isArray(body) ? body : Array.isArray(body.questions) ? body.questions : null;
    const list = many || [body];
    if (!list.length) return error(res, 400, 'No questions supplied.', 'questions_required');
    if (list.length > 1000) return error(res, 400, 'Maximum 1000 questions per request.', 'draft_limit');

    const source = many ? 'bulk' : String(body.source || 'manual') === 'bulk' ? 'bulk' : 'manual';
    const sourceFile = optionalText(Array.isArray(body) ? null : body.sourceFile);
    const rows = list.map((item) =>
      draftRow(draftPayload(item || {}), {
        source,
        source_file: sourceFile,
        created_by: req.user?.id || null,
        created_by_email: req.user?.email || null,
      })
    );
    if (!many && !String(rows[0].payload.stem || '').trim()) {
      return error(res, 400, 'Question text is required.', 'stem_required');
    }

    const { data, error: dbError } = await supabaseAdmin.from('draft_questions').insert(rows).select('*');
    if (dbError) throw dbError;

    res.locals.audit = {
      action: 'create',
      entityId: many ? null : data?.[0]?.id,
      summary: many
        ? `Saved ${data.length} draft question${data.length === 1 ? '' : 's'} from bulk import${sourceFile ? ` (${sourceFile})` : ''}`
        : `Saved draft question "${String(rows[0].stem).slice(0, 80)}"`,
    };
    if (many) return response(res, { count: data.length, ids: data.map((r) => r.id) }, 201);
    return response(res, { draft: mapDraft(data[0]) }, 201);
  } catch (e) {
    return draftFail(res, e, 'admin_draft_create_error');
  }
});

// Bulk changes, e.g. assign exam/set/subject/topic, difficulty or year to many drafts.
app.patch('/api/admin/draft-questions', adminAuth, async (req, res) => {
  try {
    const ids = draftIdList(req.body?.ids);
    const patch = req.body?.patch || {};
    if (!ids.length) return error(res, 400, 'Select at least one draft.', 'ids_required');
    if (ids.length > 2000) return error(res, 400, 'Maximum 2000 drafts per request.', 'draft_limit');
    const allowed = {};
    for (const k of [...DRAFT_ID_KEYS, 'difficulty', 'sourceYear', 'questionType', 'isActive']) {
      if (patch[k] !== undefined) allowed[k] = patch[k];
    }
    if (!Object.keys(allowed).length) return error(res, 400, 'Nothing to change.', 'empty_update');

    const { data: rows, error: loadError } = await supabaseAdmin.from('draft_questions').select('id,payload').in('id', ids);
    if (loadError) throw loadError;
    const updates = (rows || []).map((r) => ({ id: r.id, ...draftRow(draftPayload(allowed, draftPayload(r.payload || {}))) }));
    if (updates.length) {
      const { error: upError } = await supabaseAdmin.from('draft_questions').upsert(updates, { onConflict: 'id' });
      if (upError) throw upError;
    }
    res.locals.audit = { action: 'update', summary: `Updated ${updates.length} draft question(s) - ${Object.keys(allowed).join(', ')}` };
    return response(res, { updated: updates.length });
  } catch (e) {
    return draftFail(res, e, 'admin_drafts_bulk_update_error');
  }
});

app.patch('/api/admin/draft-questions/:id', adminAuth, async (req, res) => {
  try {
    const { data: current, error: loadError } = await supabaseAdmin.from('draft_questions').select('*').eq('id', req.params.id).maybeSingle();
    if (loadError) throw loadError;
    if (!current) return error(res, 404, 'Draft not found. It may already be uploaded or deleted.', 'draft_not_found');
    const payload = draftPayload(req.body || {}, draftPayload(current.payload || {}));
    const { data, error: dbError } = await supabaseAdmin
      .from('draft_questions')
      .update(draftRow(payload))
      .eq('id', req.params.id)
      .select('*')
      .maybeSingle();
    if (dbError) throw dbError;
    const names = await draftNames([data]);
    return response(res, { draft: mapDraft(data, names) });
  } catch (e) {
    return draftFail(res, e, 'admin_draft_update_error');
  }
});

app.delete('/api/admin/draft-questions/:id', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin.from('draft_questions').delete().eq('id', req.params.id).select('id');
    if (dbError) throw dbError;
    if (!data?.length) return error(res, 404, 'Draft not found.', 'draft_not_found');
    return response(res, { deleted: 1 });
  } catch (e) {
    return draftFail(res, e, 'admin_draft_delete_error');
  }
});

// { ids: [...] } or { all: true }
app.post('/api/admin/draft-questions/delete', adminAuth, async (req, res) => {
  try {
    const all = req.body?.all === true;
    const ids = draftIdList(req.body?.ids);
    if (!all && !ids.length) return error(res, 400, 'Select at least one draft.', 'ids_required');
    let query = supabaseAdmin.from('draft_questions').delete();
    query = all ? query.not('id', 'is', null) : query.in('id', ids);
    const { data, error: dbError } = await query.select('id');
    if (dbError) throw dbError;
    res.locals.audit = { action: 'delete', summary: `Deleted ${data?.length || 0} draft question(s)${all ? ' (all drafts)' : ''}` };
    return response(res, { deleted: data?.length || 0 });
  } catch (e) {
    return draftFail(res, e, 'admin_drafts_delete_error');
  }
});

// Upload (publish) a batch: { ids: [...] } up to 100 per call.
app.post('/api/admin/draft-questions/publish', adminAuth, async (req, res) => {
  try {
    const ids = draftIdList(req.body?.ids);
    if (!ids.length) return error(res, 400, 'Select at least one draft.', 'ids_required');
    if (ids.length > 100) return error(res, 400, 'Upload at most 100 drafts per request.', 'draft_limit');
    const result = await publishDrafts(ids);
    res.locals.audit = {
      action: 'create',
      summary: `Uploaded ${result.published} draft question(s) to the question bank${result.failed.length ? `, ${result.failed.length} need fixing` : ''}`,
    };
    return response(res, result);
  } catch (e) {
    return draftFail(res, e, 'admin_drafts_publish_error');
  }
});

app.post('/api/admin/draft-questions/:id/publish', adminAuth, async (req, res) => {
  try {
    const result = await publishDrafts([req.params.id]);
    if (!result.published) {
      const reason = result.failed[0]?.error || 'Draft not found. It may already be uploaded or deleted.';
      return error(res, 400, reason, 'draft_publish_failed');
    }
    res.locals.audit = { action: 'create', entityId: result.questionIds[0] || null, summary: 'Uploaded a draft question to the question bank' };
    return response(res, { published: 1, questionId: result.questionIds[0] || null });
  } catch (e) {
    return draftFail(res, e, 'admin_draft_publish_error');
  }
});

// =========================================================
// ADMIN - QUESTION BUCKETS
// =========================================================

const BUCKET_TYPES = ['csv', 'pdf', 'json', 'txt'];
const BUCKET_LETTERS = ['A', 'B', 'C', 'D', 'E'];
const BUCKET_PUBLISH_LIMIT = 15;

const BUCKET_KEYS = {
  questionid: 'questionId', qid: 'questionId', id: 'questionId', questioncode: 'questionId',
  number: 'number', no: 'number', qno: 'number', questionno: 'number', questionnumber: 'number', sno: 'number', srno: 'number', serial: 'number',
  question: 'stem', stem: 'stem', questiontext: 'stem', text: 'stem', parsedstem: 'stem',
  optiona: 'A', opta: 'A', option1: 'A', a: 'A',
  optionb: 'B', optb: 'B', option2: 'B', b: 'B',
  optionc: 'C', optc: 'C', option3: 'C', c: 'C',
  optiond: 'D', optd: 'D', option4: 'D', d: 'D',
  optione: 'E', opte: 'E', option5: 'E', e: 'E',
  correctoption: 'correctOption', answer: 'correctOption', correct: 'correctOption', key: 'correctOption', answerkey: 'correctOption', correctkey: 'correctOption', parsedanswer: 'correctOption', answeroption: 'correctOption',
  correctanswer: 'correctAnswer', answertext: 'correctAnswer', correctanswertext: 'correctAnswer',
  explanation: 'explanation', solution: 'explanation', explain: 'explanation',
  printedkeyoption: 'printedKey', printedkey: 'printedKey', officialkey: 'printedKey', printedanswer: 'printedKey',
  rationale: 'rationale',
  subject: 'subject', subjectname: 'subject',
  topic: 'topic', topicname: 'topic', chapter: 'topic',
  subtopic: 'subtopic', subtopicname: 'subtopic',
  examname: 'examName', exam: 'examName', examtitle: 'examName',
  setname: 'setName', set: 'setName', paper: 'setName', papername: 'setName',
  sourceyear: 'sourceYear', year: 'sourceYear',
  questiontype: 'questionType', type: 'questionType',
  active: 'active', isactive: 'active', enabled: 'active',
  difficulty: 'difficulty', level: 'difficulty', difficultylevel: 'difficulty',
  image: 'imageUrl', imageurl: 'imageUrl', img: 'imageUrl', imagelink: 'imageUrl',
};

const BUCKET_RAW_FIELDS = [
  'number', 'questionId', 'stem', 'correctOption', 'correctAnswer', 'explanation', 'printedKey', 'rationale',
  'subject', 'topic', 'subtopic', 'examName', 'setName', 'sourceYear', 'questionType', 'active', 'difficulty', 'imageUrl',
];

function bucketText(value) {
  if (value === undefined || value === null) return '';
  return String(value).replace(/ /g, ' ').trim();
}

function bucketNorm(value) {
  return bucketText(value).toLowerCase().replace(/&/g, ' and ').replace(/[^a-z0-9]+/g, ' ').trim();
}

function bucketRawItem(input = {}, index = 0) {
  const out = { options: {} };
  const src = input && typeof input === 'object' ? input : {};
  for (const [k, v] of Object.entries(src)) {
    if (v === undefined || v === null) continue;
    if (k === 'options' && typeof v === 'object') {
      const list = Array.isArray(v) ? v : null;
      for (let i = 0; i < BUCKET_LETTERS.length; i++) {
        const L = BUCKET_LETTERS[i];
        const val = list ? list[i] : v[L] ?? v[L.toLowerCase()];
        if (bucketText(val)) out.options[L] = bucketText(val);
      }
      continue;
    }
    if (k === 'parsedOptions' && typeof v === 'object' && !Array.isArray(v)) {
      for (const L of BUCKET_LETTERS) if (!out.options[L] && bucketText(v[L])) out.options[L] = bucketText(v[L]);
      continue;
    }
    if (typeof v === 'object') continue;
    const target = BUCKET_KEYS[String(k).toLowerCase().replace(/[^a-z0-9]/g, '')];
    if (!target) continue;
    if (BUCKET_LETTERS.includes(target)) {
      if (!out.options[target] && bucketText(v)) out.options[target] = bucketText(v);
    } else if (out[target] === undefined || out[target] === '') {
      out[target] = bucketText(v);
    }
  }
  const clean = { options: {} };
  for (const L of BUCKET_LETTERS) if (out.options[L]) clean.options[L] = out.options[L];
  for (const f of BUCKET_RAW_FIELDS) if (out[f] !== undefined && out[f] !== '') clean[f] = out[f];
  if (!clean.number) clean.number = String(index + 1);
  return clean;
}

function bucketAnswer(raw) {
  const opts = raw.options || {};
  const fromText = (text) => {
    const t = bucketNorm(text);
    if (!t) return '';
    return BUCKET_LETTERS.find((L) => opts[L] && bucketNorm(opts[L]) === t) || '';
  };
  const c = bucketText(raw.correctOption);
  if (/^[A-Ea-e]$/.test(c)) return c.toUpperCase();
  const lead = c.match(/^(?:option|opt|ans|answer)?\s*[:\-]?\s*\(?([A-Ea-e])\)?(?:\s*[\).:\-].*)?$/i);
  if (lead) return lead[1].toUpperCase();
  if (/^[1-5]$/.test(c)) return BUCKET_LETTERS[Number(c) - 1];
  return fromText(raw.correctAnswer) || fromText(c);
}

function bucketDifficulty(value) {
  const t = bucketNorm(value);
  if (!t) return null;
  const n = Number(t);
  if (Number.isFinite(n)) return Math.min(5, Math.max(1, Math.round(n)));
  const words = { 'very easy': 1, easy: 2, medium: 3, moderate: 3, average: 3, hard: 4, difficult: 4, tough: 4, 'very hard': 5, 'very difficult': 5 };
  return words[t] ?? null;
}

function bucketActive(value) {
  const t = bucketNorm(value);
  if (!t) return true;
  if (['false', 'no', '0', 'disabled', 'disable', 'inactive', 'off', 'hidden'].includes(t)) return false;
  return true;
}

function bucketYear(value) {
  const m = bucketText(value).match(/\b(19[5-9]\d|20\d\d|2100)\b/);
  return m ? Number(m[1]) : null;
}

function bucketQuestionId(value) {
  const t = bucketText(value);
  if (!t) return '';
  if (/^(?:q|que|ques|question)?[\s._#-]*\d+$/i.test(t)) return '';
  return t.slice(0, 120);
}

async function bucketContext() {
  const [exams, sets, subjects, nodes] = await Promise.all([
    supabaseAdmin.from('exams').select('id,name,code').order('name', { ascending: true }),
    supabaseAdmin.from('sets').select('id,name,exam_id,year,set_type').order('created_at', { ascending: false }).limit(5000),
    supabaseAdmin.from('subjects').select('id,name,exam_id').order('name', { ascending: true }).limit(5000),
    supabaseAdmin.from('taxonomy_nodes').select('id,name,node_type,subject_id,exam_id,parent_id').order('name', { ascending: true }).limit(20000),
  ]);
  for (const r of [exams, sets, subjects, nodes]) if (r.error) throw r.error;
  const ctx = {
    exams: exams.data || [],
    sets: sets.data || [],
    subjects: subjects.data || [],
    nodes: nodes.data || [],
  };
  ctx.examById = new Map(ctx.exams.map((x) => [String(x.id), x]));
  ctx.setById = new Map(ctx.sets.map((x) => [String(x.id), x]));
  ctx.subjectById = new Map(ctx.subjects.map((x) => [String(x.id), x]));
  ctx.nodeById = new Map(ctx.nodes.map((x) => [String(x.id), x]));
  return ctx;
}

function bucketFindExam(ctx, name) {
  const n = bucketNorm(name);
  if (!n) return null;
  return ctx.exams.find((x) => bucketNorm(x.name) === n) || ctx.exams.find((x) => x.code && bucketNorm(x.code) === n) || null;
}

function bucketFindSet(ctx, name, examId, year) {
  const n = bucketNorm(name);
  if (!n) return null;
  let list = ctx.sets.filter((x) => bucketNorm(x.name) === n);
  if (examId) {
    const inExam = list.filter((x) => String(x.exam_id) === String(examId));
    if (inExam.length) list = inExam;
  }
  if (year && list.length > 1) {
    const sameYear = list.filter((x) => Number(x.year) === Number(year));
    if (sameYear.length) list = sameYear;
  }
  return list[0] || null;
}

function bucketTarget(ctx, target) {
  if (!target || !target.type || target.type === 'none') return { examIds: [], setIds: [], labels: [] };
  if (target.type === 'set') {
    const set = ctx.setById.get(String(target.id));
    if (!set) return null;
    const exam = ctx.examById.get(String(set.exam_id));
    return { examIds: set.exam_id ? [String(set.exam_id)] : [], setIds: [String(set.id)], labels: [exam?.name, set.name].filter(Boolean), year: set.year };
  }
  if (target.type === 'exam') {
    const exam = ctx.examById.get(String(target.id));
    if (!exam) return null;
    return { examIds: [String(exam.id)], setIds: [], labels: [exam.name] };
  }
  return null;
}

function bucketResolveExam(ctx, raw, settings) {
  const examName = bucketText(raw.examName);
  const setName = bucketText(raw.setName);
  const key = bucketNorm([examName, setName].filter(Boolean).join(' / '));
  const label = [examName, setName].filter(Boolean).join(' / ');
  const mapped = (settings.examMap || {})[key];
  if (mapped) {
    const t = bucketTarget(ctx, mapped);
    if (t) return { ...t, key, label, status: 'mapped' };
  }
  if (!key) return { examIds: [], setIds: [], labels: [], key, label, status: 'blank' };

  const year = bucketYear(raw.sourceYear);
  const exam = bucketFindExam(ctx, examName);
  if (setName) {
    const set = bucketFindSet(ctx, setName, exam?.id, year);
    if (set) return { ...bucketTarget(ctx, { type: 'set', id: set.id }), key, label, status: 'matched' };
  }
  if (exam && !setName) return { examIds: [String(exam.id)], setIds: [], labels: [exam.name], key, label, status: 'matched' };
  if (examName && !exam) {
    const set = bucketFindSet(ctx, examName, null, year);
    if (set) return { ...bucketTarget(ctx, { type: 'set', id: set.id }), key, label, status: 'matched' };
  }
  return { examIds: [], setIds: [], labels: [], key, label, status: 'missing' };
}

function bucketFindSubject(ctx, name, examIds) {
  const n = bucketNorm(name);
  const list = ctx.subjects.filter((x) => bucketNorm(x.name) === n);
  return (
    list.find((x) => !x.exam_id) ||
    list.find((x) => examIds.includes(String(x.exam_id))) ||
    null
  );
}

function bucketFindNode(ctx, subjectId, parentId, name) {
  const n = bucketNorm(name);
  const list = ctx.nodes.filter((x) => String(x.subject_id || '') === String(subjectId) && bucketNorm(x.name) === n);
  return (
    list.find((x) => String(x.parent_id || '') === String(parentId || '')) ||
    (!parentId ? list.find((x) => String(x.node_type || '').toUpperCase() === 'TAG') : null) ||
    null
  );
}

function bucketResolveTaxonomy(ctx, raw, settings, examIds) {
  const taxMap = settings.taxMap || {};
  const auto = settings.autoCreateTaxonomy !== false;
  const out = { subjectIds: [], topicIds: [], names: [], create: [], issues: [], entries: [] };
  const s = bucketText(raw.subject);
  const t = bucketText(raw.topic);
  const st = bucketText(raw.subtopic);
  if (!s) {
    if (t || st) out.issues.push('Subject missing for topic');
    return out;
  }

  const sKey = `subject|${bucketNorm(s)}`;
  let subject = taxMap[sKey] ? ctx.subjectById.get(String(taxMap[sKey])) : null;
  let sStatus = subject ? 'mapped' : '';
  if (!subject) {
    subject = bucketFindSubject(ctx, s, examIds);
    sStatus = subject ? 'matched' : '';
  }
  if (!subject) {
    const other = ctx.subjects.find((x) => bucketNorm(x.name) === bucketNorm(s));
    if (other && !auto) out.issues.push(`Subject "${s}" belongs to another exam`);
  }
  out.entries.push({ key: sKey, kind: 'subject', name: s, parent: '', status: subject ? sStatus : auto ? 'new' : 'missing', id: subject ? String(subject.id) : '' });
  if (!subject && !auto) out.issues.push(`Subject not found: ${s}`);
  out.names.push(subject ? subject.name : s);
  if (subject) out.subjectIds.push(String(subject.id));
  else if (auto) out.create.push({ kind: 'subject', name: s, key: sKey });

  if (!t) {
    if (st) out.issues.push('Topic missing for sub-topic');
    return out;
  }
  const tKey = `topic|${bucketNorm(s)}|${bucketNorm(t)}`;
  let topic = subject && taxMap[tKey] ? ctx.nodeById.get(String(taxMap[tKey])) : null;
  let tStatus = topic ? 'mapped' : '';
  if (!topic && subject) {
    topic = bucketFindNode(ctx, subject.id, null, t);
    tStatus = topic ? 'matched' : '';
  }
  out.entries.push({ key: tKey, kind: 'topic', name: t, parent: s, subjectId: subject ? String(subject.id) : '', status: topic ? tStatus : auto ? 'new' : 'missing', id: topic ? String(topic.id) : '' });
  if (!topic && !auto) out.issues.push(`Topic not found: ${t}`);
  out.names.push(topic ? topic.name : t);
  if (topic) out.topicIds.push(String(topic.id));
  else if (auto) out.create.push({ kind: 'topic', name: t, key: tKey, subjectKey: sKey });

  if (!st) return out;
  const stKey = `subtopic|${bucketNorm(s)}|${bucketNorm(t)}|${bucketNorm(st)}`;
  let sub = topic && taxMap[stKey] ? ctx.nodeById.get(String(taxMap[stKey])) : null;
  let stStatus = sub ? 'mapped' : '';
  if (!sub && topic) {
    sub = bucketFindNode(ctx, subject.id, topic.id, st);
    stStatus = sub ? 'matched' : '';
  }
  out.entries.push({ key: stKey, kind: 'subtopic', name: st, parent: `${s} › ${t}`, subjectId: subject ? String(subject.id) : '', topicId: topic ? String(topic.id) : '', status: sub ? stStatus : auto ? 'new' : 'missing', id: sub ? String(sub.id) : '' });
  if (!sub && !auto) out.issues.push(`Sub-topic not found: ${st}`);
  out.names.push(sub ? sub.name : st);
  if (sub) out.topicIds.push(String(sub.id));
  else if (auto) out.create.push({ kind: 'subtopic', name: st, key: stKey, topicKey: tKey, subjectKey: sKey });
  return out;
}

function bucketResolveItem(ctx, row, settings = {}) {
  const raw = row.raw || {};
  const options = {};
  for (const L of BUCKET_LETTERS) if (bucketText(raw.options?.[L])) options[L] = bucketText(raw.options[L]);
  const questionType = (bucketText(raw.questionType) || 'MCQ').toUpperCase();
  const correctOption = bucketAnswer(raw);
  const stem = bucketText(raw.stem);
  const issues = [];
  if (!stem) issues.push('Question text missing');
  if (questionType === 'MCQ') {
    if (!['A', 'B', 'C', 'D'].every((L) => options[L])) issues.push('Options A-D incomplete');
    if (!correctOption || !options[correctOption]) issues.push('Correct answer not set');
  }

  const exam = bucketResolveExam(ctx, raw, settings);
  if (exam.status === 'missing') issues.push(`Exam / set not found: ${exam.label}`);
  const tax = bucketResolveTaxonomy(ctx, raw, settings, exam.examIds);
  issues.push(...tax.issues);

  for (const id of tax.subjectIds) {
    const subj = ctx.subjectById.get(id);
    if (subj?.exam_id && exam.examIds.length && !exam.examIds.includes(String(subj.exam_id))) {
      issues.push(`Subject "${subj.name}" belongs to another exam`);
    }
  }

  const defaults = settings.defaults || {};
  const difficulty = bucketDifficulty(raw.difficulty) ?? bucketDifficulty(defaults.difficulty) ?? 1;
  const sourceYear = bucketYear(raw.sourceYear) ?? exam.year ?? bucketYear(defaults.sourceYear) ?? null;

  const body = {
    stem,
    questionType,
    options,
    correctOption: correctOption || null,
    explanation: bucketText(raw.explanation) || null,
    difficulty,
    sourceYear,
    isActive: bucketActive(raw.active),
    imageUrl: bucketText(raw.imageUrl) || null,
    examIds: exam.examIds,
    setIds: exam.setIds,
    subjectIds: tax.subjectIds,
    topicIds: tax.topicIds,
  };
  const qid = bucketQuestionId(raw.questionId);
  if (qid) body.questionId = qid;

  return {
    body,
    issues: [...new Set(issues)],
    exam,
    taxonomy: tax,
    view: {
      number: bucketText(raw.number),
      questionId: qid || null,
      examLabels: exam.labels,
      examStatus: exam.status,
      examText: exam.label,
      subject: tax.names[0] || '',
      topic: tax.names[1] || '',
      subtopic: tax.names[2] || '',
      newTaxonomy: tax.create.map((c) => c.name),
      printedKey: bucketText(raw.printedKey) || null,
      rationale: bucketText(raw.rationale) || null,
      correctAnswer: bucketText(raw.correctAnswer) || null,
    },
  };
}

function bucketMapRow(row, resolved) {
  return {
    id: row.id,
    position: row.position,
    status: row.status,
    error: row.error || null,
    publishedId: row.question_id || null,
    raw: row.raw || {},
    stem: resolved.body.stem,
    questionType: resolved.body.questionType,
    options: resolved.body.options,
    correctOption: resolved.body.correctOption,
    explanation: resolved.body.explanation,
    difficulty: resolved.body.difficulty,
    sourceYear: resolved.body.sourceYear,
    isActive: resolved.body.isActive,
    imageUrl: resolved.body.imageUrl,
    ready: row.status === 'published' ? true : resolved.issues.length === 0,
    issues: row.status === 'published' ? [] : resolved.issues,
    ...resolved.view,
  };
}

function mapBucket(row) {
  return {
    id: row.id,
    name: row.name,
    sourceType: row.source_type,
    sourceFile: row.source_file || null,
    status: row.status,
    total: row.total_count || 0,
    ready: row.ready_count || 0,
    published: row.published_count || 0,
    settings: row.settings || {},
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    publishedAt: row.published_at || null,
    createdByEmail: row.created_by_email || null,
  };
}

function bucketSettings(input = {}, base = {}) {
  const out = { ...base };
  if (input.autoCreateTaxonomy !== undefined) out.autoCreateTaxonomy = parseBoolean(input.autoCreateTaxonomy, true);
  const cleanMap = (m) => {
    const r = {};
    for (const [k, v] of Object.entries(m && typeof m === 'object' ? m : {})) {
      if (v === null || v === undefined || v === '') continue;
      r[String(k)] = v;
    }
    return r;
  };
  if (input.examMap !== undefined) {
    const r = {};
    for (const [k, v] of Object.entries(cleanMap(input.examMap))) {
      if (v && typeof v === 'object' && ['set', 'exam', 'none'].includes(v.type)) r[k] = { type: v.type, id: v.id ? String(v.id) : null };
    }
    out.examMap = r;
  }
  if (input.taxMap !== undefined) {
    const r = {};
    for (const [k, v] of Object.entries(cleanMap(input.taxMap))) r[k] = String(v);
    out.taxMap = r;
  }
  if (input.defaults !== undefined) {
    const d = input.defaults && typeof input.defaults === 'object' ? input.defaults : {};
    out.defaults = {
      difficulty: bucketDifficulty(d.difficulty),
      sourceYear: bucketYear(d.sourceYear),
    };
  }
  if (out.autoCreateTaxonomy === undefined) out.autoCreateTaxonomy = true;
  return out;
}

async function bucketLoad(id) {
  const { data, error: dbError } = await supabaseAdmin.from('question_buckets').select('*').eq('id', id).maybeSingle();
  if (dbError) throw dbError;
  if (!data) {
    const err = new Error('Bucket not found. It may have been deleted.');
    err.status = 404;
    err.code = 'bucket_not_found';
    throw err;
  }
  return data;
}

async function bucketItems(bucketId, extra) {
  const rows = [];
  for (let from = 0; ; from += 1000) {
    let q = supabaseAdmin.from('question_bucket_items').select('*').eq('bucket_id', bucketId);
    if (extra) q = extra(q);
    const { data, error: dbError } = await q.order('position', { ascending: true }).range(from, from + 999);
    if (dbError) throw dbError;
    rows.push(...(data || []));
    if (!data || data.length < 1000) break;
  }
  return rows;
}

async function bucketRefreshCounts(bucket, rows, ctx) {
  const settings = bucket.settings || {};
  const total = rows.length;
  const published = rows.filter((r) => r.status === 'published').length;
  const ready = rows.filter((r) => r.status !== 'published' && bucketResolveItem(ctx, r, settings).issues.length === 0).length;
  const status = total && published === total ? 'published' : published ? 'partial' : 'draft';
  const patch = { total_count: total, ready_count: ready, published_count: published, status };
  if (status === 'published' && !bucket.published_at) patch.published_at = now();
  const changed = Object.entries(patch).some(([k, v]) => bucket[k] !== v);
  if (!changed) return bucket;
  const { data, error: dbError } = await supabaseAdmin.from('question_buckets').update({ ...patch, updated_at: now() }).eq('id', bucket.id).select('*').maybeSingle();
  if (dbError) throw dbError;
  return data || { ...bucket, ...patch };
}

function bucketItemRows(bucketId, items, startPosition, ctx, settings) {
  return items.map((item, i) => {
    const raw = bucketRawItem(item, startPosition + i);
    const resolved = bucketResolveItem(ctx, { raw }, settings);
    return {
      bucket_id: bucketId,
      position: startPosition + i + 1,
      raw,
      stem: String(raw.stem || '').slice(0, 2000),
      ready: resolved.issues.length === 0,
      issues: resolved.issues,
      status: 'pending',
    };
  });
}

function bucketMappingSummary(rowsResolved) {
  const exams = new Map();
  const tax = new Map();
  for (const { row, resolved } of rowsResolved) {
    if (row.status === 'published') continue;
    const e = resolved.exam;
    const cur = exams.get(e.key) || { key: e.key, name: e.label, status: e.status, labels: e.labels, count: 0 };
    cur.count += 1;
    exams.set(e.key, cur);
    for (const t of resolved.taxonomy.entries) {
      const entry = tax.get(t.key) || { ...t, count: 0 };
      entry.count += 1;
      tax.set(t.key, entry);
    }
  }
  const order = { missing: 0, new: 1, blank: 2, mapped: 3, matched: 4 };
  const sort = (a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9) || String(a.name).localeCompare(String(b.name));
  return { exams: [...exams.values()].sort(sort), taxonomy: [...tax.values()].sort(sort) };
}

function bucketFail(res, e, code) {
  const msg = String(e?.message || '');
  if (/question_bucket/.test(msg) && /(exist|schema cache|find)/i.test(msg)) {
    return error(res, 500, `Question bucket tables are missing. Run question_buckets.sql in Supabase. (${msg})`, 'bucket_table_missing');
  }
  return adminFail(res, e, code);
}

app.get('/api/admin/question-buckets', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin.from('question_buckets').select('*').order('created_at', { ascending: false }).limit(500);
    if (dbError) throw dbError;
    return response(res, { buckets: (data || []).map(mapBucket) });
  } catch (e) {
    return bucketFail(res, e, 'admin_buckets_list_error');
  }
});

app.post('/api/admin/question-buckets', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const name = requiredText(body.name, 'Bucket name');
    const sourceType = String(body.sourceType || 'csv').toLowerCase();
    if (!BUCKET_TYPES.includes(sourceType)) return error(res, 400, 'File type must be CSV, PDF or JSON.', 'bucket_type');
    const items = Array.isArray(body.items) ? body.items : [];
    if (items.length > 500) return error(res, 400, 'Send at most 500 questions per request.', 'bucket_limit');
    const settings = bucketSettings(body.settings || {}, {});

    const { data: bucket, error: dbError } = await supabaseAdmin
      .from('question_buckets')
      .insert({
        name: name.slice(0, 200),
        source_type: sourceType,
        source_file: optionalText(body.sourceFile),
        settings,
        created_by: req.user?.id || null,
        created_by_email: req.user?.email || null,
      })
      .select('*')
      .single();
    if (dbError) throw dbError;

    if (items.length) {
      try {
        const ctx = await bucketContext();
        const rows = bucketItemRows(bucket.id, items, 0, ctx, settings);
        const { error: insError } = await supabaseAdmin.from('question_bucket_items').insert(rows);
        if (insError) throw insError;
        await bucketRefreshCounts(bucket, await bucketItems(bucket.id), ctx);
      } catch (e) {
        await supabaseAdmin.from('question_buckets').delete().eq('id', bucket.id);
        throw e;
      }
    }
    res.locals.audit = { action: 'create', entityId: bucket.id, summary: `Created question bucket "${bucket.name}" with ${items.length} question(s)` };
    return response(res, { bucket: mapBucket(await bucketLoad(bucket.id)) }, 201);
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_create_error');
  }
});

app.post('/api/admin/question-buckets/:id/items', adminAuth, async (req, res) => {
  try {
    const bucket = await bucketLoad(req.params.id);
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    if (!items.length) return error(res, 400, 'No questions supplied.', 'questions_required');
    if (items.length > 500) return error(res, 400, 'Send at most 500 questions per request.', 'bucket_limit');
    const { data: last, error: lastError } = await supabaseAdmin
      .from('question_bucket_items')
      .select('position')
      .eq('bucket_id', bucket.id)
      .order('position', { ascending: false })
      .limit(1)
      .maybeSingle();
    if (lastError) throw lastError;
    const ctx = await bucketContext();
    const rows = bucketItemRows(bucket.id, items, Number(last?.position || 0), ctx, bucket.settings || {});
    const { error: insError } = await supabaseAdmin.from('question_bucket_items').insert(rows);
    if (insError) throw insError;
    const updated = await bucketRefreshCounts(bucket, await bucketItems(bucket.id), ctx);
    res.locals.audit = { action: 'update', entityId: bucket.id, summary: `Added ${rows.length} question(s) to bucket "${bucket.name}"` };
    return response(res, { added: rows.length, bucket: mapBucket(updated) }, 201);
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_items_add_error');
  }
});

app.get('/api/admin/question-buckets/:id', adminAuth, async (req, res) => {
  try {
    let bucket = await bucketLoad(req.params.id);
    const [rows, ctx] = await Promise.all([bucketItems(bucket.id), bucketContext()]);
    bucket = await bucketRefreshCounts(bucket, rows, ctx);
    const settings = bucket.settings || {};
    const resolvedRows = rows.map((row) => ({ row, resolved: bucketResolveItem(ctx, row, settings) }));
    return response(res, {
      bucket: mapBucket(bucket),
      items: resolvedRows.map(({ row, resolved }) => bucketMapRow(row, resolved)),
      mapping: bucketMappingSummary(resolvedRows),
      options: {
        exams: ctx.exams.map((x) => ({ id: x.id, name: x.name })),
        sets: ctx.sets.map((x) => ({ id: x.id, name: x.name, examId: x.exam_id, year: x.year, setType: x.set_type })),
        subjects: ctx.subjects.map((x) => ({ id: x.id, name: x.name, examId: x.exam_id })),
        taxonomy: ctx.nodes.map((x) => ({ id: x.id, name: x.name, subjectId: x.subject_id, parentId: x.parent_id, nodeType: x.node_type })),
      },
    });
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_get_error');
  }
});

app.patch('/api/admin/question-buckets/:id', adminAuth, async (req, res) => {
  try {
    const bucket = await bucketLoad(req.params.id);
    const body = req.body || {};
    const update = { updated_at: now() };
    if (body.name !== undefined) update.name = requiredText(body.name, 'Bucket name').slice(0, 200);
    if (body.settings !== undefined) update.settings = bucketSettings(body.settings || {}, bucket.settings || {});
    const { data, error: dbError } = await supabaseAdmin.from('question_buckets').update(update).eq('id', bucket.id).select('*').maybeSingle();
    if (dbError) throw dbError;
    const ctx = await bucketContext();
    const refreshed = await bucketRefreshCounts(data, await bucketItems(bucket.id), ctx);
    return response(res, { bucket: mapBucket(refreshed) });
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_update_error');
  }
});

app.delete('/api/admin/question-buckets/:id', adminAuth, async (req, res) => {
  try {
    const bucket = await bucketLoad(req.params.id);
    const { error: dbError } = await supabaseAdmin.from('question_buckets').delete().eq('id', bucket.id);
    if (dbError) throw dbError;
    res.locals.audit = { action: 'delete', entityId: bucket.id, summary: `Deleted question bucket "${bucket.name}"` };
    return response(res, { deleted: 1 });
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_delete_error');
  }
});

app.patch('/api/admin/question-buckets/:id/items/:itemId', adminAuth, async (req, res) => {
  try {
    const bucket = await bucketLoad(req.params.id);
    const { data: row, error: loadError } = await supabaseAdmin
      .from('question_bucket_items')
      .select('*')
      .eq('id', req.params.itemId)
      .eq('bucket_id', bucket.id)
      .maybeSingle();
    if (loadError) throw loadError;
    if (!row) return error(res, 404, 'Question not found in this bucket.', 'bucket_item_not_found');
    if (row.status === 'published') return error(res, 400, 'This question is already published. Edit it from the Question Bank.', 'bucket_item_published');

    const body = req.body || {};
    const merged = { ...(row.raw || {}), options: { ...(row.raw?.options || {}) } };
    for (const f of BUCKET_RAW_FIELDS) {
      if (body[f] === undefined) continue;
      const v = bucketText(body[f]);
      if (v) merged[f] = v;
      else delete merged[f];
    }
    if (body.options && typeof body.options === 'object') {
      merged.options = {};
      for (const L of BUCKET_LETTERS) if (bucketText(body.options[L])) merged.options[L] = bucketText(body.options[L]);
    }
    if (body.correctOption !== undefined) delete merged.correctAnswer;
    const raw = bucketRawItem(merged, Number(row.position || 1) - 1);
    if (merged.number) raw.number = merged.number;

    const ctx = await bucketContext();
    const resolved = bucketResolveItem(ctx, { raw }, bucket.settings || {});
    const { data, error: dbError } = await supabaseAdmin
      .from('question_bucket_items')
      .update({ raw, stem: String(raw.stem || '').slice(0, 2000), ready: resolved.issues.length === 0, issues: resolved.issues, status: 'pending', error: null, updated_at: now() })
      .eq('id', row.id)
      .select('*')
      .maybeSingle();
    if (dbError) throw dbError;
    await bucketRefreshCounts(bucket, await bucketItems(bucket.id), ctx);
    return response(res, { item: bucketMapRow(data, resolved) });
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_item_update_error');
  }
});

app.post('/api/admin/question-buckets/:id/items/delete', adminAuth, async (req, res) => {
  try {
    const bucket = await bucketLoad(req.params.id);
    const ids = draftIdList(req.body?.ids);
    if (!ids.length) return error(res, 400, 'Select at least one question.', 'ids_required');
    const { data, error: dbError } = await supabaseAdmin
      .from('question_bucket_items')
      .delete()
      .eq('bucket_id', bucket.id)
      .neq('status', 'published')
      .in('id', ids)
      .select('id');
    if (dbError) throw dbError;
    const ctx = await bucketContext();
    const updated = await bucketRefreshCounts(bucket, await bucketItems(bucket.id), ctx);
    res.locals.audit = { action: 'update', entityId: bucket.id, summary: `Removed ${data?.length || 0} question(s) from bucket "${bucket.name}"` };
    return response(res, { deleted: data?.length || 0, bucket: mapBucket(updated) });
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_items_delete_error');
  }
});

async function bucketInsertSubject(ctx, name) {
  const payload = {
    id: await generatedTextId('subjects', `root-${name}`, 'subject'),
    name,
    exam_id: null,
    question_count: 0,
    node_type: 'SUBJECT',
    slug: slugify(name, 'subject'),
    display_order: 0,
  };
  const { data, error: dbError } = await supabaseAdmin.from('subjects').insert(payload).select('id,name,exam_id').single();
  if (dbError) throw dbError;
  ctx.subjects.push(data);
  ctx.subjectById.set(String(data.id), data);
  return data;
}

async function bucketInsertNode(ctx, name, subjectId, parentId, nodeType) {
  const payload = {
    id: await generatedTextId('taxonomy_nodes', `${subjectId}-${name}`, 'node'),
    parent_id: parentId,
    subject_id: subjectId,
    exam_id: null,
    name,
    node_type: nodeType,
    slug: slugify(name, 'node'),
    display_order: 0,
  };
  const { data, error: dbError } = await supabaseAdmin.from('taxonomy_nodes').insert(payload).select('id,name,node_type,subject_id,exam_id,parent_id').single();
  if (dbError) throw dbError;
  ctx.nodes.push(data);
  ctx.nodeById.set(String(data.id), data);
  return data;
}

async function bucketEnsureTaxonomy(ctx, raws, settings) {
  const taxMap = settings.taxMap || {};
  let created = 0;
  for (const raw of raws) {
    const s = bucketText(raw.subject);
    const t = bucketText(raw.topic);
    const st = bucketText(raw.subtopic);
    if (!s) continue;
    const exam = bucketResolveExam(ctx, raw, settings);
    const sKey = `subject|${bucketNorm(s)}`;
    let subject = taxMap[sKey] ? ctx.subjectById.get(String(taxMap[sKey])) : null;
    if (!subject) subject = bucketFindSubject(ctx, s, exam.examIds);
    if (!subject) {
      subject = await bucketInsertSubject(ctx, s);
      created += 1;
    }
    if (!t) continue;
    const tKey = `topic|${bucketNorm(s)}|${bucketNorm(t)}`;
    let topic = taxMap[tKey] ? ctx.nodeById.get(String(taxMap[tKey])) : null;
    if (!topic) topic = bucketFindNode(ctx, subject.id, null, t);
    if (!topic) {
      topic = await bucketInsertNode(ctx, t, String(subject.id), null, 'TAG');
      created += 1;
    }
    if (!st) continue;
    const stKey = `subtopic|${bucketNorm(s)}|${bucketNorm(t)}|${bucketNorm(st)}`;
    let sub = taxMap[stKey] ? ctx.nodeById.get(String(taxMap[stKey])) : null;
    if (!sub) sub = bucketFindNode(ctx, subject.id, topic.id, st);
    if (!sub) {
      await bucketInsertNode(ctx, st, String(subject.id), String(topic.id), 'SUBTAG');
      created += 1;
    }
  }
  return created;
}

app.post('/api/admin/question-buckets/:id/publish', adminAuth, async (req, res) => {
  try {
    const bucket = await bucketLoad(req.params.id);
    const settings = bucket.settings || {};
    const cursor = Math.max(0, Math.floor(number(req.body?.cursor, 0)));
    const limit = Math.min(BUCKET_PUBLISH_LIMIT, Math.max(1, Math.floor(number(req.body?.limit, BUCKET_PUBLISH_LIMIT))));
    const onlyIds = draftIdList(req.body?.ids);

    let q = supabaseAdmin
      .from('question_bucket_items')
      .select('*')
      .eq('bucket_id', bucket.id)
      .neq('status', 'published')
      .gt('position', cursor)
      .order('position', { ascending: true })
      .limit(limit);
    if (onlyIds.length) q = q.in('id', onlyIds);
    const { data: rows, error: loadError } = await q;
    if (loadError) throw loadError;

    const ctx = await bucketContext();
    const failed = [];
    let published = 0;
    let skipped = 0;
    const candidates = [];
    for (const row of rows || []) {
      const resolved = bucketResolveItem(ctx, row, settings);
      const blocking = resolved.issues;
      if (blocking.length) {
        skipped += 1;
        failed.push({ id: row.id, stem: String(row.raw?.stem || '').slice(0, 120), error: blocking.join(', ') });
        continue;
      }
      candidates.push(row);
    }

    let createdTaxonomy = 0;
    if (candidates.length && settings.autoCreateTaxonomy !== false) {
      createdTaxonomy = await bucketEnsureTaxonomy(ctx, candidates.map((r) => r.raw || {}), settings);
    }

    for (const row of candidates) {
      const resolved = bucketResolveItem(ctx, row, settings);
      if (resolved.issues.length || resolved.taxonomy.create.length) {
        const reason = resolved.issues.length ? resolved.issues.join(', ') : 'Taxonomy could not be created';
        failed.push({ id: row.id, stem: String(row.raw?.stem || '').slice(0, 120), error: reason });
        await supabaseAdmin.from('question_bucket_items').update({ status: 'failed', error: reason, updated_at: now() }).eq('id', row.id);
        continue;
      }
      const body = { ...resolved.body };
      if (body.options) {
        const o = {};
        for (const [k, v] of Object.entries(body.options)) if (String(v || '').trim()) o[k] = String(v).trim();
        body.options = o;
      }
      try {
        const question = await createQuestionFromBody(body);
        published += 1;
        await supabaseAdmin
          .from('question_bucket_items')
          .update({ status: 'published', error: null, question_id: question?.id ? String(question.id) : null, ready: true, issues: [], updated_at: now() })
          .eq('id', row.id);
      } catch (e) {
        const reason = e?.code === '23505' || /duplicate key/i.test(String(e?.message || ''))
          ? `Question ID "${body.questionId || ''}" already exists in the question bank`
          : e?.message || 'Upload failed.';
        failed.push({ id: row.id, stem: String(body.stem || '').slice(0, 120), error: reason });
        await supabaseAdmin.from('question_bucket_items').update({ status: 'failed', error: reason, updated_at: now() }).eq('id', row.id);
      }
    }

    const nextCursor = rows && rows.length ? Number(rows[rows.length - 1].position) : cursor;
    let remainingQuery = supabaseAdmin
      .from('question_bucket_items')
      .select('id', { count: 'exact', head: true })
      .eq('bucket_id', bucket.id)
      .neq('status', 'published')
      .gt('position', nextCursor);
    if (onlyIds.length) remainingQuery = remainingQuery.in('id', onlyIds);
    const { count: remaining, error: countError } = await remainingQuery;
    if (countError) throw countError;

    const updated = await bucketRefreshCounts(await bucketLoad(bucket.id), await bucketItems(bucket.id), ctx);
    res.locals.audit = {
      action: 'create',
      entityId: bucket.id,
      summary: `Published ${published} question(s) from bucket "${bucket.name}"${failed.length ? `, ${failed.length} need fixing` : ''}`,
    };
    return response(res, {
      published,
      skipped,
      failed,
      createdTaxonomy,
      cursor: nextCursor,
      remaining: remaining || 0,
      bucket: mapBucket(updated),
    });
  } catch (e) {
    return bucketFail(res, e, 'admin_bucket_publish_error');
  }
});

// =========================================================
// ADMIN - SITE CONTROLS (stored as rows in app_config)
// =========================================================
// The user app already receives every app_config row from GET /api/app-config.
// Maintenance mode is also enforced here on the server (see maintenanceGate).

const SITE_CONTROL_DEFAULTS = {
  feature_flags: {
    maintenance_mode: false,
    market_enabled: true,
    mock_enabled: true,
    review_enabled: true,
  },
  maintenance: {
    message: 'PYQ Pulse is under maintenance. Please try again in a little while.',
  },
  app_update: {
    latest_version: '',
    min_version: '',
    force_update: false,
    update_url: '',
    message: '',
  },
  announcement: {
    enabled: false,
    text: '',
    type: 'info',
  },
  support: {
    email: '',
    phone: '',
    whatsapp: '',
  },
  default_limits: {
    practiceQuestions: 10,
    quizQuestions: 10,
    testQuestions: 30,
  },
};
const SITE_CONTROL_KEYS = Object.keys(SITE_CONTROL_DEFAULTS);

async function readSiteControlRows() {
  try {
    const { data } = await supabaseAdmin
      .from('app_config')
      .select('key,value')
      .in('key', SITE_CONTROL_KEYS);
    const out = {};
    for (const row of data || []) out[row.key] = row.value;
    return out;
  } catch (_) {
    return null;
  }
}

function plainObject(value) {
  if (value && typeof value === 'string') {
    try { value = JSON.parse(value); } catch (_) { return {}; }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

async function siteControls() {
  const stored = (await readSiteControlRows()) || {};
  const out = {};
  for (const key of SITE_CONTROL_KEYS) {
    out[key] = { ...SITE_CONTROL_DEFAULTS[key], ...plainObject(stored[key]) };
  }
  return out;
}

function cleanSiteControl(key, input) {
  const base = SITE_CONTROL_DEFAULTS[key];
  const value = plainObject(input);
  const out = {};
  for (const [field, def] of Object.entries(base)) {
    const v = value[field];
    if (typeof def === 'boolean') out[field] = v === undefined ? def : parseBoolean(v);
    else if (typeof def === 'number') {
      const n = Math.floor(number(v, def));
      out[field] = Math.max(1, Math.min(500, Number.isFinite(n) ? n : def));
    } else out[field] = v === undefined || v === null ? def : String(v).trim().slice(0, 1000);
  }
  if (key === 'announcement' && !['info', 'warning', 'success'].includes(out.type)) out.type = 'info';
  // keep any extra flags that were added earlier (e.g. by another tool)
  if (key === 'feature_flags') {
    for (const [field, v] of Object.entries(value)) {
      if (!(field in out) && typeof v === 'boolean') out[field] = v;
    }
  }
  return out;
}

let maintenanceCache = { at: 0, on: false, message: '' };
async function maintenanceState() {
  if (Date.now() - maintenanceCache.at < 15000) return maintenanceCache;
  const controls = await siteControls();
  maintenanceCache = {
    at: Date.now(),
    on: Boolean(controls.feature_flags.maintenance_mode),
    message: controls.maintenance.message || SITE_CONTROL_DEFAULTS.maintenance.message,
  };
  return maintenanceCache;
}

app.get('/api/admin/site-controls', adminAuth, async (req, res) => {
  try {
    const controls = await siteControls();
    const { data } = await supabaseAdmin
      .from('app_config')
      .select('key,updated_at')
      .in('key', SITE_CONTROL_KEYS);
    const updated = (data || [])
      .map((r) => r.updated_at)
      .filter(Boolean)
      .sort()
      .pop() || null;
    return response(res, { controls, updatedAt: updated });
  } catch (e) {
    return adminFail(res, e, 'admin_site_controls_error', 500);
  }
});

app.put('/api/admin/site-controls', adminAuth, async (req, res) => {
  try {
    const body = req.body?.controls || req.body || {};
    const rows = [];
    for (const key of SITE_CONTROL_KEYS) {
      if (body[key] === undefined) continue;
      rows.push({ key, value: cleanSiteControl(key, body[key]), updated_at: now() });
    }
    if (!rows.length) return error(res, 400, 'No site controls supplied.', 'empty_update');

    const { error: dbError } = await supabaseAdmin
      .from('app_config')
      .upsert(rows, { onConflict: 'key' });
    if (dbError) throw dbError;

    maintenanceCache = { at: 0, on: false, message: '' };
    return response(res, { controls: await siteControls(), updatedAt: now() });
  } catch (e) {
    return adminFail(res, e, 'admin_site_controls_update_error');
  }
});

// =========================================================
// ADMIN - BANNERS
// =========================================================

app.get('/api/admin/banners', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('banners')
      .select('*')
      .order('sort_order', { ascending: true })
      .order('created_at', { ascending: false });

    if (dbError) throw dbError;

    return response(res, {
      banners: (data || []).map(mapBanner),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_banners_error', 500);
  }
});

app.post('/api/admin/banners', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const title = requiredText(bodyValue(body, 'title'), 'title');
    const id = await generatedTextId('banners', title, 'banner');

    const { data, error: dbError } = await supabaseAdmin
      .from('banners')
      .insert({
        id,
        title,
        subtitle: optionalText(bodyValue(body, 'subtitle')),
        image_url: optionalText(bodyValue(body, 'imageUrl', 'image_url')),
        is_active: parseBoolean(bodyValue(body, 'isActive', 'is_active', true)),
        sort_order: number(bodyValue(body, 'sortOrder', 'sort_order', 0)),
      })
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(res, { banner: mapBanner(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_banner_create_error');
  }
});

app.patch('/api/admin/banners/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('banners', 'id', req.params.id, 'Banner');

    const body = req.body || {};
    const update = {};

    if (body.title !== undefined) update.title = requiredText(body.title, 'title');
    if (body.subtitle !== undefined) update.subtitle = optionalText(body.subtitle);
    if (body.imageUrl !== undefined || body.image_url !== undefined) {
      update.image_url = optionalText(bodyValue(body, 'imageUrl', 'image_url'));
    }
    if (body.isActive !== undefined || body.is_active !== undefined) {
      update.is_active = parseBoolean(bodyValue(body, 'isActive', 'is_active'));
    }
    if (body.sortOrder !== undefined || body.sort_order !== undefined) {
      update.sort_order = number(bodyValue(body, 'sortOrder', 'sort_order', 0));
    }

    ensureNonEmptyUpdate(update);
    update.updated_at = now();

    const { data, error: dbError } = await supabaseAdmin
      .from('banners')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Banner');

    return response(res, { banner: mapBanner(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_banner_update_error');
  }
});

app.delete('/api/admin/banners/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('banners', 'id', req.params.id, 'Banner');

    const { error: dbError } = await supabaseAdmin
      .from('banners')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_banner_delete_error');
  }
});

// =========================================================
// ADMIN - SUBSCRIPTION PLANS
// =========================================================

app.get('/api/admin/subscription-plans', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('subscription_plans')
      .select('*')
      .order('price', { ascending: true });

    if (dbError) throw dbError;

    return response(res, {
      plans: (data || []).map(mapPlan),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_plans_error', 500);
  }
});

app.post('/api/admin/subscription-plans', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const name = requiredText(bodyValue(body, 'name'), 'name');
    const id = await generatedTextId('subscription_plans', name, 'plan');
    const price = nullableNumber(bodyValue(body, 'price'), 0);

    const { data, error: dbError } = await supabaseAdmin
      .from('subscription_plans')
      .insert({
        id,
        name,
        description: optionalText(bodyValue(body, 'description')),
        duration_days: positiveInt(
          bodyValue(body, 'durationDays', 'duration_days', 30),
          30
        ),
        price,
        mrp: nullableNumber(bodyValue(body, 'mrp')),
        currency: String(bodyValue(body, 'currency', 'currency', 'INR')),
        is_active: parseBoolean(bodyValue(body, 'isActive', 'is_active', true)),
      })
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(res, { plan: mapPlan(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_plan_create_error');
  }
});

app.patch('/api/admin/subscription-plans/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('subscription_plans', 'id', req.params.id, 'Subscription plan');

    const body = req.body || {};
    const update = {};

    if (
      body.name !== undefined ||
      body.examName !== undefined ||
      body.exam_name !== undefined
    ) {
      const name = body.name ?? body.examName ?? body.exam_name;
      update.name = requiredText(name, 'name');
    }
    if (body.description !== undefined) update.description = optionalText(body.description);
    if (body.durationDays !== undefined || body.duration_days !== undefined) {
      update.duration_days = positiveInt(
        bodyValue(body, 'durationDays', 'duration_days', 30),
        30
      );
    }
    if (body.price !== undefined) update.price = nullableNumber(body.price, 0);
    if (body.mrp !== undefined) update.mrp = nullableNumber(body.mrp);
    if (body.currency !== undefined) update.currency = String(body.currency);
    if (body.isActive !== undefined || body.is_active !== undefined) {
      update.is_active = parseBoolean(bodyValue(body, 'isActive', 'is_active'));
    }

    ensureNonEmptyUpdate(update);
    update.updated_at = now();

    const { data, error: dbError } = await supabaseAdmin
      .from('subscription_plans')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Subscription plan');

    return response(res, { plan: mapPlan(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_plan_update_error');
  }
});

app.delete('/api/admin/subscription-plans/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('subscription_plans', 'id', req.params.id, 'Subscription plan');

    const { error: dbError } = await supabaseAdmin
      .from('subscription_plans')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_plan_delete_error');
  }
});

// =========================================================
// ADMIN - MARKET PRODUCTS
// =========================================================

app.get('/api/admin/market-products', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('market_products')
      .select('*')
      .order('display_order', { ascending: true })
      .order('created_at', { ascending: false });

    if (dbError) throw dbError;

    return response(res, {
      products: (data || []).map(mapProduct),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_products_error', 500);
  }
});

app.post('/api/admin/market-products', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const title = requiredText(bodyValue(body, 'title'), 'title');
    const id = await generatedTextId('market_products', title, 'product');

    const { data, error: dbError } = await supabaseAdmin
      .from('market_products')
      .insert({
        id,
        title,
        description: optionalText(bodyValue(body, 'description')),
        category: optionalText(bodyValue(body, 'category')),
        type: optionalText(bodyValue(body, 'type')),
        price: nullableNumber(bodyValue(body, 'price')),
        sale_price: nullableNumber(bodyValue(body, 'salePrice', 'sale_price')),
        mrp: nullableNumber(bodyValue(body, 'mrp')),
        currency: String(bodyValue(body, 'currency', 'currency', 'INR')),
        stock: nullableNumber(bodyValue(body, 'stock')),
        is_active: parseBoolean(bodyValue(body, 'isActive', 'is_active', true)),
        featured: parseBoolean(bodyValue(body, 'featured', 'featured', false)),
        image_url: optionalText(bodyValue(body, 'imageUrl', 'image_url')),
        ...productExtraPayload(body, false),
      })
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(res, { product: mapProduct(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_product_create_error');
  }
});

app.patch('/api/admin/market-products/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('market_products', 'id', req.params.id, 'Market product');

    const body = req.body || {};
    const update = {};

    if (body.title !== undefined) update.title = requiredText(body.title, 'title');
    if (body.description !== undefined) update.description = optionalText(body.description);
    if (body.category !== undefined) update.category = optionalText(body.category);
    if (body.type !== undefined) update.type = optionalText(body.type);
    if (body.price !== undefined) update.price = nullableNumber(body.price);
    if (body.salePrice !== undefined || body.sale_price !== undefined) {
      update.sale_price = nullableNumber(bodyValue(body, 'salePrice', 'sale_price'));
    }
    if (body.mrp !== undefined) update.mrp = nullableNumber(body.mrp);
    if (body.currency !== undefined) update.currency = String(body.currency);
    if (body.stock !== undefined) update.stock = nullableNumber(body.stock);
    if (body.isActive !== undefined || body.is_active !== undefined) {
      update.is_active = parseBoolean(bodyValue(body, 'isActive', 'is_active'));
    }
    if (body.featured !== undefined) update.featured = parseBoolean(body.featured);
    if (body.imageUrl !== undefined || body.image_url !== undefined) {
      update.image_url = optionalText(bodyValue(body, 'imageUrl', 'image_url'));
    }
    Object.assign(update, productExtraPayload(body, true));

    ensureNonEmptyUpdate(update);
    update.updated_at = now();

    const { data, error: dbError } = await supabaseAdmin
      .from('market_products')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Market product');

    return response(res, { product: mapProduct(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_product_update_error');
  }
});

app.delete('/api/admin/market-products/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('market_products', 'id', req.params.id, 'Market product');

    const { error: dbError } = await supabaseAdmin
      .from('market_products')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_product_delete_error');
  }
});

// =========================================================
// ADMIN - MODE RULES
// =========================================================

app.get('/api/admin/mode-rules', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('mode_rules')
      .select('*')
      .order('mode', { ascending: true });

    if (dbError) throw dbError;

    return response(res, {
      rules: (data || []).map(mapModeRule),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_mode_rules_error', 500);
  }
});

app.post('/api/admin/mode-rules', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const mode = requiredText(bodyValue(body, 'mode'), 'mode');
    const id = await generatedTextId('mode_rules', mode, 'rule');
    const source = String(bodyValue(body, 'source', 'source', 'supabase'));

    const minQuestions = positiveInt(
      bodyValue(body, 'minQuestions', 'min_questions', 1),
      1
    );
    const maxQuestions = positiveInt(
      bodyValue(body, 'maxQuestions', 'max_questions', 30),
      30
    );

    if (maxQuestions < minQuestions) {
      return error(res, 400, 'maxQuestions must be >= minQuestions.', 'invalid_question_range');
    }

    const { data, error: dbError } = await supabaseAdmin
      .from('mode_rules')
      .insert({
        id,
        source,
        mode,
        min_questions: minQuestions,
        max_questions: maxQuestions,
        timer_type: String(bodyValue(body, 'timerType', 'timer_type', 'none')),
        allow_resume: parseBoolean(bodyValue(body, 'allowResume', 'allow_resume', true)),
        allow_skip: parseBoolean(bodyValue(body, 'allowSkip', 'allow_skip', true)),
        allow_instant_feedback: Boolean(
          bodyValue(body, 'allowInstantFeedback', 'allow_instant_feedback', true)
        ),
        allow_explanation: Boolean(
          bodyValue(body, 'allowExplanation', 'allow_explanation', true)
        ),
      })
      .select('*')
      .single();

    if (dbError) throw dbError;

    return response(res, { rule: mapModeRule(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_mode_rule_create_error');
  }
});

app.patch('/api/admin/mode-rules/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('mode_rules', 'id', req.params.id, 'Mode rule');

    const body = req.body || {};
    const update = {};

    if (body.source !== undefined) update.source = String(body.source);
    if (body.mode !== undefined) update.mode = requiredText(body.mode, 'mode');

    if (body.minQuestions !== undefined || body.min_questions !== undefined) {
      update.min_questions = positiveInt(
        bodyValue(body, 'minQuestions', 'min_questions', 1),
        1
      );
    }

    if (body.maxQuestions !== undefined || body.max_questions !== undefined) {
      update.max_questions = positiveInt(
        bodyValue(body, 'maxQuestions', 'max_questions', 30),
        30
      );
    }

    if (update.max_questions !== undefined &&
        update.min_questions !== undefined &&
        update.max_questions < update.min_questions) {
      return error(res, 400, 'maxQuestions must be >= minQuestions.', 'invalid_question_range');
    }

    if (body.timerType !== undefined || body.timer_type !== undefined) {
      update.timer_type = String(bodyValue(body, 'timerType', 'timer_type'));
    }
    if (body.allowResume !== undefined || body.allow_resume !== undefined) {
      update.allow_resume = parseBoolean(bodyValue(body, 'allowResume', 'allow_resume'));
    }
    if (body.allowSkip !== undefined || body.allow_skip !== undefined) {
      update.allow_skip = parseBoolean(bodyValue(body, 'allowSkip', 'allow_skip'));
    }
    if (body.allowInstantFeedback !== undefined || body.allow_instant_feedback !== undefined) {
      update.allow_instant_feedback = Boolean(
        bodyValue(body, 'allowInstantFeedback', 'allow_instant_feedback')
      );
    }
    if (body.allowExplanation !== undefined || body.allow_explanation !== undefined) {
      update.allow_explanation = Boolean(
        bodyValue(body, 'allowExplanation', 'allow_explanation')
      );
    }

    ensureNonEmptyUpdate(update);

    const { data, error: dbError } = await supabaseAdmin
      .from('mode_rules')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();

    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Mode rule');

    return response(res, { rule: mapModeRule(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_mode_rule_update_error');
  }
});

// ---------------------------------------------------------
// ADMIN - MODE RULES > SCORE PATTERNS
// Marks per right answer, per wrong answer (negative) and per skipped question.
// An exam picks one of these patterns (exams.scoring_pattern_id). Up to
// Highlighting is done per EXAM (exam form: "Highlight this exam scoring pattern"), max MAX_HIGHLIGHTED_EXAMS.
// ---------------------------------------------------------
const MAX_HIGHLIGHTED_EXAMS = 5;

async function validScoringPatternId(value) {
  const id = optionalText(value);
  if (!id) return null; // "not applied"
  await assertExists('scoring_patterns', 'id', id, 'Score pattern');
  return id;
}

async function assertExamHighlightRoom(exceptExamId) {
  let query = supabaseAdmin
    .from('exams')
    .select('id', { count: 'exact', head: true })
    .eq('is_scoring_highlighted', true);
  if (exceptExamId) query = query.neq('id', exceptExamId);
  const { count, error: dbError } = await query;
  if (dbError) throw dbError;
  if (Number(count || 0) >= MAX_HIGHLIGHTED_EXAMS) {
    const err = new Error(`You can highlight at most ${MAX_HIGHLIGHTED_EXAMS} exam scoring patterns. Remove a highlight from another exam first.`);
    err.status = 400;
    err.code = 'too_many_highlighted_exams';
    throw err;
  }
}

function scoringPatternPayload(body, partial) {
  const out = {};
  const has = (a, b) => body[a] !== undefined || body[b] !== undefined;
  if (!partial || body.name !== undefined) out.name = requiredText(body.name, 'name');
  if (!partial || body.description !== undefined) out.description = optionalText(body.description);
  if (!partial || has('correctMarks', 'correct_marks')) {
    const n = nullableNumber(bodyValue(body, 'correctMarks', 'correct_marks'));
    if (n === null || n <= 0) {
      const err = new Error('correctMarks must be a number greater than 0.');
      err.status = 400;
      err.code = 'invalid_correct_marks';
      throw err;
    }
    out.correct_marks = n;
  }
  if (!partial || has('wrongMarks', 'wrong_marks')) {
    const n = nullableNumber(bodyValue(body, 'wrongMarks', 'wrong_marks'), 0);
    out.wrong_marks = Math.abs(n); // stored positive, applied as a deduction
  }
  if (!partial || has('skipMarks', 'skip_marks')) {
    out.skip_marks = nullableNumber(bodyValue(body, 'skipMarks', 'skip_marks'), 0);
  }
  if (!partial || has('isActive', 'is_active')) {
    out.is_active = parseBoolean(bodyValue(body, 'isActive', 'is_active', true), true);
  }
  if (!partial || has('displayOrder', 'display_order')) {
    out.display_order = number(bodyValue(body, 'displayOrder', 'display_order', 0));
  }
  return out;
}

app.get('/api/admin/mode-rules/scoring-patterns', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('scoring_patterns')
      .select('*')
      .order('display_order', { ascending: true })
      .order('name', { ascending: true });
    if (dbError) throw dbError;
    return response(res, {
      patterns: (data || []).map(mapScoringPattern),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_scoring_patterns_error', 500);
  }
});

app.post('/api/admin/mode-rules/scoring-patterns', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const payload = scoringPatternPayload(body, false);
    payload.id = await generatedTextId('scoring_patterns', payload.name, 'score');

    const { data, error: dbError } = await supabaseAdmin
      .from('scoring_patterns')
      .insert(payload)
      .select('*')
      .single();
    if (dbError) throw dbError;
    return response(res, { pattern: mapScoringPattern(data) }, 201);
  } catch (e) {
    return adminFail(res, e, 'admin_scoring_pattern_create_error');
  }
});

app.patch('/api/admin/mode-rules/scoring-patterns/:id', adminAuth, async (req, res) => {
  try {
    const existing = await assertExists('scoring_patterns', 'id', req.params.id, 'Score pattern');
    const update = scoringPatternPayload(req.body || {}, true);
    ensureNonEmptyUpdate(update);
    update.updated_at = now();

    const { data, error: dbError } = await supabaseAdmin
      .from('scoring_patterns')
      .update(update)
      .eq('id', req.params.id)
      .select('*')
      .limit(1)
      .maybeSingle();
    if (dbError) throw dbError;
    requireUpdatedRow(data, 'Score pattern');
    return response(res, { pattern: mapScoringPattern(data) });
  } catch (e) {
    return adminFail(res, e, 'admin_scoring_pattern_update_error');
  }
});

app.delete('/api/admin/mode-rules/scoring-patterns/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('scoring_patterns', 'id', req.params.id, 'Score pattern');
    // exams.scoring_pattern_id and sessions.scoring_pattern_id are ON DELETE SET NULL
    // (old results keep their own copy of the marks).
    const { error: dbError } = await supabaseAdmin
      .from('scoring_patterns')
      .delete()
      .eq('id', req.params.id);
    if (dbError) throw dbError;
    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_scoring_pattern_delete_error');
  }
});

app.delete('/api/admin/mode-rules/:id', adminAuth, async (req, res) => {
  try {
    await assertExists('mode_rules', 'id', req.params.id, 'Mode rule');

    const { error: dbError } = await supabaseAdmin
      .from('mode_rules')
      .delete()
      .eq('id', req.params.id);

    if (dbError) throw dbError;

    return response(res, { deleted: true, id: req.params.id });
  } catch (e) {
    return adminFail(res, e, 'admin_mode_rule_delete_error');
  }
});

// =========================================================
// ADMIN - AUDIT LOGS (READ ONLY)
// =========================================================

function mapAuditLog(row) {
  return {
    id: row.id,
    createdAt: row.created_at,
    adminId: row.admin_id || null,
    adminEmail: row.admin_email || null,
    action: row.action,
    method: row.method,
    entityType: row.entity_type || null,
    entityId: row.entity_id || null,
    summary: row.summary || '',
    path: row.path || null,
    statusCode: row.status_code ?? null,
    success: Boolean(row.success),
    errorMessage: row.error_message || null,
    details: row.details || null,
    ip: row.ip || null,
    userAgent: row.user_agent || null,
    durationMs: row.duration_ms ?? null,
  };
}

// GET /api/admin/audit-logs?page=1&pageSize=25&search=&action=&entity=&admin=&status=success|failed&from=&to=
app.get('/api/admin/audit-logs', adminAuth, async (req, res) => {
  try {
    const page = Math.max(1, Math.floor(number(req.query.page, 1)));
    const pageSize = Math.min(100, Math.max(1, Math.floor(number(req.query.pageSize, 25))));

    let query = supabaseAdmin.from('audit_logs').select('*', { count: 'exact' });

    const search = String(req.query.search || '').trim().replace(/[,()%]/g, ' ');
    if (search) {
      query = query.or(
        `summary.ilike.%${search}%,admin_email.ilike.%${search}%,entity_id.ilike.%${search}%,entity_type.ilike.%${search}%`
      );
    }
    const action = String(req.query.action || '').trim();
    if (action) query = query.eq('action', action);
    const entity = String(req.query.entity || '').trim();
    if (entity) query = query.eq('entity_type', entity);
    const adminEmail = String(req.query.admin || '').trim();
    if (adminEmail) query = query.eq('admin_email', adminEmail);
    const status = String(req.query.status || '').trim();
    if (status === 'success') query = query.eq('success', true);
    if (status === 'failed') query = query.eq('success', false);
    const from = String(req.query.from || '').trim();
    if (from) query = query.gte('created_at', new Date(from).toISOString());
    const to = String(req.query.to || '').trim();
    if (to) {
      const end = new Date(to);
      end.setDate(end.getDate() + 1); // the whole "to" day
      query = query.lt('created_at', end.toISOString());
    }

    const { data, error: dbError, count } = await query
      .order('created_at', { ascending: false })
      .range((page - 1) * pageSize, page * pageSize - 1);
    if (dbError) throw dbError;

    // values for the filter drop-downs
    const { data: recent } = await supabaseAdmin
      .from('audit_logs')
      .select('entity_type,admin_email')
      .order('created_at', { ascending: false })
      .limit(1000);

    return response(res, {
      logs: (data || []).map(mapAuditLog),
      writeError: auditLastWriteError,
      total: count ?? 0,
      page,
      pageSize,
      filters: {
        entities: [...new Set((recent || []).map((r) => r.entity_type).filter(Boolean))].sort(),
        admins: [...new Set((recent || []).map((r) => r.admin_email).filter(Boolean))].sort(),
      },
    });
  } catch (e) {
    // Only a real "table does not exist" error gets the table-missing message.
    // Anything else (e.g. 42501 permission denied) shows the real Supabase error.
    if (e?.code === '42P01' || e?.code === 'PGRST205') {
      return error(res, 500, `Audit log table is missing. (${e.message || e.code})`, 'audit_table_missing');
    }
    return adminFail(res, e, 'admin_audit_logs_error', 500);
  }
});

// Writes and removes a test row, so the admin can see whether logging works.
app.get('/api/admin/audit-logs/check', adminAuth, async (req, res) => {
  const row = {
    admin_id: req.user?.id || null,
    admin_email: req.user?.email || null,
    action: 'test',
    method: 'GET',
    entity_type: 'audit check',
    entity_id: null,
    summary: 'Audit log self-check',
    path: '/api/admin/audit-logs/check',
    status_code: 200,
    success: true,
  };
  const { data, error: insertError } = await supabaseAdmin.from('audit_logs').insert(row).select('id').maybeSingle();
  if (insertError) {
    auditLastWriteError = { message: insertError.message, code: insertError.code || null, hint: insertError.hint || null, at: now() };
    return response(res, { ok: false, error: auditLastWriteError });
  }
  if (data?.id) await supabaseAdmin.from('audit_logs').delete().eq('id', data.id);
  auditLastWriteError = null;
  return response(res, { ok: true });
});

app.get('/api/admin/audit-logs/:id', adminAuth, async (req, res) => {
  try {
    const row = await assertExists('audit_logs', 'id', req.params.id, 'Audit log');
    return response(res, { log: mapAuditLog(row) });
  } catch (e) {
    return adminFail(res, e, 'admin_audit_log_error', 500);
  }
});

// =========================================================
// ADMIN - ORDERS (READ ONLY)
// =========================================================

app.get('/api/admin/orders', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('order_intents')
      .select('*')
      .order('created_at', { ascending: false });

    if (req.query.status) query = query.eq('status', String(req.query.status));
    if (req.query.userId || req.query.user_id) {
      query = query.eq('user_id', String(req.query.userId || req.query.user_id));
    }

    const limit = Math.min(Math.max(number(req.query.limit, 100), 1), 200);
    const { data, error: dbError } = await query.limit(limit);
    if (dbError) throw dbError;

    return response(res, {
      orders: (data || []).map((row) => ({
        id: row.id,
        userId: row.user_id,
        status: row.status,
        items: row.items || [],
        paymentUrl: row.payment_url,
        createdAt: row.created_at,
      })),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_orders_error', 500);
  }
});

app.get('/api/admin/orders/:id', adminAuth, async (req, res) => {
  try {
    const { data: row, error: dbError } = await supabaseAdmin
      .from('order_intents')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (dbError) throw dbError;
    if (!row) return error(res, 404, 'Order not found.', 'order_not_found');

    return response(res, {
      order: {
        id: row.id,
        userId: row.user_id,
        status: row.status,
        items: row.items || [],
        paymentUrl: row.payment_url,
        createdAt: row.created_at,
      },
    });
  } catch (e) {
    return adminFail(res, e, 'admin_order_get_error', 500);
  }
});

// =========================================================
// ADMIN - USERS / SUBSCRIPTIONS (READ ONLY)
// =========================================================

app.get('/api/admin/users', adminAuth, async (req, res) => {
  try {
    let query = supabaseAdmin
      .from('profiles')
      .select('*')
      .order('created_at', { ascending: false });

    if (req.query.search) {
      const search = String(req.query.search);
      query = query.or(`name.ilike.%${search}%,email.ilike.%${search}%`);
    }

    const limit = Math.min(
      Math.max(number(req.query.limit, 50), 1),
      200
    );

    const { data, error: dbError } = await query.limit(limit);
    if (dbError) throw dbError;

    return response(res, {
      users: (data || []).map((row) => ({
        id: row.id,
        name: row.name,
        email: row.email,
        avatarUrl: row.avatar_url,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      })),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_users_error', 500);
  }
});

app.get('/api/admin/users/:id', adminAuth, async (req, res) => {
  try {
    const { data: profile, error: profileError } = await supabaseAdmin
      .from('profiles')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (profileError) throw profileError;
    if (!profile) return error(res, 404, 'User not found.', 'user_not_found');

    const { data: subscriptions, error: subError } = await supabaseAdmin
      .from('user_subscriptions')
      .select(`
        *,
        plan:subscription_plans(*)
      `)
      .eq('user_id', req.params.id)
      .order('created_at', { ascending: false });

    if (subError) throw subError;

    return response(res, {
      user: {
        id: profile.id,
        name: profile.name,
        email: profile.email,
        avatarUrl: profile.avatar_url,
        createdAt: profile.created_at,
        updatedAt: profile.updated_at,
      },
      subscriptions: (subscriptions || []).map((row) => ({
        id: row.id,
        planId: row.plan_id,
        planName: row.plan?.name || null,
        status: row.status,
        startedAt: row.started_at,
        expiresAt: row.expires_at,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      })),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_user_get_error', 500);
  }
});

// =========================================================
// ADMIN - HEALTH
// =========================================================

app.get('/api/admin/health', adminAuth, async (req, res) => {
  try {
    const { data, error: dbError } = await supabaseAdmin
      .from('app_config')
      .select('key')
      .limit(1);

    if (dbError) throw dbError;

    return response(res, {
      ok: true,
      database: 'supabase',
      checkedAt: now(),
      configRowsReadable: Array.isArray(data),
    });
  } catch (e) {
    return adminFail(res, e, 'admin_health_error', 500);
  }
});

/*
|--------------------------------------------------------------------------
| USER / MOBILE APIs
|--------------------------------------------------------------------------
|
| Merged from the standalone user server. Existing /api/* paths are kept
| unchanged so current mobile/user clients do not need endpoint changes.
|
*/

app.get(
  '/api/app-config',
  async (req, res) => {
    try {
      const { data, error: dbError } =
        await supabaseAdmin
          .from('app_config')
          .select('key,value');

      if (dbError) throw dbError;

      const config = {};

      for (const row of data || []) {
        config[row.key] = row.value;
      }

      return response(res, {
        config: {
          feature_flags: {
            market_enabled: true,
            mock_enabled: true,
            review_enabled: true,
            maintenance_mode: false,
            ...(config.feature_flags || {}),
          },
          default_limits: {
            practiceQuestions: 10,
            quizQuestions: 10,
            testQuestions: 30,
            ...(config.default_limits || {}),
          },
          ...config,
          resolvedAt: now(),
        },
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'config_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| BANNERS
|--------------------------------------------------------------------------
*/

app.get(
  '/api/banners',
  async (req, res) => {
    try {
      const { data, error: dbError } =
        await supabaseAdmin
          .from('banners')
          .select('*')
          .eq('is_active', true)
          .order('sort_order', {
            ascending: true,
          });

      if (dbError) throw dbError;

      const banners = (data || []).map(
        (row) => ({
          id: row.id,
          title: row.title,
          subtitle: row.subtitle,
          imageUrl: row.image_url,
          isActive: row.is_active,
          sortOrder: row.sort_order,
        })
      );

      return response(res, {
        banners,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'banners_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| EXAMS
|--------------------------------------------------------------------------
*/

app.get(
  '/api/exams',
  async (req, res) => {
    try {
      const { data, error: dbError } =
        await supabaseAdmin
          .from('exams')
          .select('*')
          .eq('is_active', true)
          .order('display_order', {
            ascending: true,
          });

      if (dbError) throw dbError;

      const exams = (data || []).map(
        (row) => ({
          id: row.id,
          name: row.name,
          code: row.code,
          shortName: row.short_name,
          description: row.description,

          isActive: row.is_active,
          isFeatured: row.is_featured,
          displayOrder: row.display_order,

          totalSets: row.total_sets,
          totalQuestionsAvailable:
            row.total_questions_available,
          freeSets: row.free_sets,
          iconUrl: row.icon_url || null,
          bannerUrl: row.banner_url || null,
          scoringPatternId: row.scoring_pattern_id || null,
          isScoringHighlighted: Boolean(row.is_scoring_highlighted),
        })
      );

      return response(res, {
        exams,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'exams_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| SETS
|--------------------------------------------------------------------------
*/

app.get(
  '/api/sets',
  async (req, res) => {
    try {
      let query = supabaseAdmin
        .from('sets')
        .select('*')
        .eq('is_published', true)
        .order('created_at', {
          ascending: false,
        });

      if (req.query.examId) {
        query = query.eq(
          'exam_id',
          req.query.examId
        );
      }

      if (req.query.subjectId) {
        query = query.eq(
          'subject_id',
          req.query.subjectId
        );
      }

      if (req.query.setType) {
        query = query.eq(
          'set_type',
          req.query.setType
        );
      }

      const { data, error: dbError } =
        await query;

      if (dbError) throw dbError;

      const sets = (data || []).map(
        (row) => ({
          id: row.id,
          name: row.name,

          examId: row.exam_id,
          examName: row.exam_name,

          subjectId: row.subject_id,

          setType: row.set_type,
          year: row.year,

          totalQuestions:
            row.total_questions,

          isFree: row.is_free,
          isPublished: row.is_published,
          accessStatus: row.access_status,
        })
      );

      return response(res, {
        sets,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'sets_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| MARKET PRODUCTS
|--------------------------------------------------------------------------
*/

app.get(
  '/api/market-products',
  async (req, res) => {
    try {
      const { data, error: dbError } =
        await supabaseAdmin
          .from('market_products')
          .select('*')
          .eq('is_active', true)
          .order('featured', { ascending: false })
          .order('display_order', { ascending: true })
          .order('created_at', { ascending: false });

      if (dbError) throw dbError;

      let products = (data || []).map(mapProduct);

      // optional server side search / filter / sort (the app can also do this on the phone)
      const search = String(req.query.search || req.query.q || '').trim().toLowerCase();
      const category = String(req.query.category || '').trim().toLowerCase();
      if (search) {
        products = products.filter((p) =>
          [p.title, p.description, p.category, p.subjectLabel, p.badge]
            .some((v) => String(v || '').toLowerCase().includes(search))
        );
      }
      if (category) products = products.filter((p) => String(p.category || '').toLowerCase() === category);
      if (String(req.query.featured || '') === 'true') products = products.filter((p) => p.isFeatured);
      if (String(req.query.hasOffer || '') === 'true') products = products.filter((p) => p.hasOffer);

      const pay = (p) => Number(p.salePrice ?? p.price ?? 0);
      const sort = String(req.query.sort || 'featured');
      if (sort === 'priceLow') products.sort((a, b) => pay(a) - pay(b));
      else if (sort === 'priceHigh') products.sort((a, b) => pay(b) - pay(a));
      else if (sort === 'discount') products.sort((a, b) => Number(b.discountPercent || 0) - Number(a.discountPercent || 0));
      else if (sort === 'name') products.sort((a, b) => String(a.title || '').localeCompare(String(b.title || '')));
      else if (sort === 'rating') products.sort((a, b) => Number(b.rating || 0) - Number(a.rating || 0));

      return response(res, { products });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'products_error'
      );
    }
  }
);

app.get(
  '/api/market-products/:id',
  async (req, res) => {
    try {
      const { data, error: dbError } = await supabaseAdmin
        .from('market_products')
        .select('*')
        .eq('id', req.params.id)
        .eq('is_active', true)
        .maybeSingle();
      if (dbError) throw dbError;
      if (!data) return error(res, 404, 'Product not found.', 'product_not_found');
      return response(res, { product: mapProduct(data) });
    } catch (e) {
      return error(res, 500, e.message, 'product_error');
    }
  }
);

/*
|--------------------------------------------------------------------------
| SUBSCRIPTIONS
|--------------------------------------------------------------------------
*/

app.get(
  '/api/subscription-plans',
  auth,
  async (req, res) => {
    try {
      const { data: plans, error: plansError } =
        await supabaseAdmin
          .from('subscription_plans')
          .select('*')
          .eq('is_active', true)
          .order('price', {
            ascending: true,
          });

      if (plansError) throw plansError;

      const { data: subscriptions, error: subError } =
        await supabaseAdmin
          .from('user_subscriptions')
          .select(`
            *,
            plan:subscription_plans(*)
          `)
          .eq('user_id', req.user.id)
          .eq('status', 'ACTIVE')
          .order('created_at', {
            ascending: false,
          })
          .limit(1);

      if (subError) throw subError;

      const active =
        subscriptions?.[0] || null;

      return response(res, {
        plans: (plans || []).map(
          (row) => ({
            id: row.id,
            name: row.name,
            description: row.description,
            durationDays: row.duration_days,

            price: String(row.price),
            mrp:
              row.mrp !== null
                ? String(row.mrp)
                : null,

            currency: row.currency,

            hasAccess:
              active?.plan_id === row.id,
          })
        ),

        activeSubscription: active
          ? {
              id: active.id,
              planId: active.plan_id,
              planName:
                active.plan?.name || null,
              status: active.status,
              startedAt: active.started_at,
              expiresAt: active.expires_at,
            }
          : null,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'subscription_error'
      );
    }
  }
);

app.get(
  '/api/subscriptions/catalog',
  auth,
  async (req, res) => {
    try {
      const { data: plans, error: plansError } = await supabaseAdmin
        .from('subscription_plans')
        .select('*')
        .eq('is_active', true)
        .order('price', { ascending: true });

      if (plansError) throw plansError;

      const { data: subscriptions, error: subError } = await supabaseAdmin
        .from('user_subscriptions')
        .select(`
          *,
          plan:subscription_plans(*)
        `)
        .eq('user_id', req.user.id)
        .eq('status', 'ACTIVE')
        .order('created_at', { ascending: false })
        .limit(1);

      if (subError) throw subError;

      const active = subscriptions?.[0] || null;

      return response(res, {
        plans: (plans || []).map((row) => ({
          id: row.id,
          name: row.name,
          description: row.description,
          durationDays: row.duration_days,
          price: String(row.price),
          mrp: row.mrp !== null ? String(row.mrp) : null,
          currency: row.currency,
          hasAccess: active?.plan_id === row.id,
        })),
        activeSubscription: active
          ? {
              id: active.id,
              planId: active.plan_id,
              planName: active.plan?.name || null,
              status: active.status,
              startedAt: active.started_at,
              expiresAt: active.expires_at,
            }
          : null,
      });
    } catch (e) {
      return error(res, 500, e.message, 'subscription_catalog_error');
    }
  }
);

/*
|--------------------------------------------------------------------------
| TAXONOMY
|--------------------------------------------------------------------------
*/

app.get(
  '/api/taxonomy/subjects',
  async (req, res) => {
    try {
      const { data, error: dbError } =
        await supabaseAdmin
          .from('subjects')
          .select('*')
          .order('display_order', {
            ascending: true,
          });

      if (dbError) throw dbError;

      return response(res, {
        subjects: (data || []).map(
          (row) => ({
            id: row.id,
            name: row.name,
            examId: row.exam_id,
            questionCount:
              row.question_count,
            nodeType: row.node_type,
            slug: row.slug,
            displayOrder:
              row.display_order,
          })
        ),
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'subjects_error'
      );
    }
  }
);

app.get(
  '/api/subjects/shortcuts',
  async (req, res) => {
    try {
      const { data, error: dbError } = await supabaseAdmin
        .from('subjects')
        .select('*')
        .order('display_order', { ascending: true });

      if (dbError) throw dbError;

      return response(res, {
        subjects: (data || []).map((row) => ({
          id: row.id,
          name: row.name,
          examId: row.exam_id,
          questionCount: row.question_count,
          nodeType: row.node_type,
          slug: row.slug,
          displayOrder: row.display_order,
        })),
      });
    } catch (e) {
      return error(res, 500, e.message, 'subjects_shortcuts_error');
    }
  }
);

app.get(
  '/api/taxonomy/tree',
  async (req, res) => {
    try {
      const setId = String(
        req.query.setId || ''
      ).trim();

      // Without a setId, keep the existing
      // behaviour and return the complete taxonomy.
      if (!setId) {
        const {
          data,
          error: dbError,
        } = await supabaseAdmin
          .from('taxonomy_nodes')
          .select('*')
          .order('display_order', {
            ascending: true,
          });

        if (dbError) throw dbError;

        return response(res, {
          nodes: (data || []).map(
            (row) => ({
              id: row.id,
              parentId: row.parent_id,
              subjectId: row.subject_id,
              examId: row.exam_id,
              name: row.name,
              nodeType: row.node_type,
              slug: row.slug,
              displayOrder:
                row.display_order,
            })
          ),
        });
      }

      // --------------------------------------------------
      // 1. Get questions belonging to this set
      // --------------------------------------------------
      const {
        data: setQuestionRows,
        error: setQuestionsError,
      } = await supabaseAdmin
        .from('set_questions')
        .select('question_id')
        .eq('set_id', setId);

      if (setQuestionsError)
        throw setQuestionsError;

      const questionIds = [
        ...new Set(
          (setQuestionRows || [])
            .map((row) => row.question_id)
            .filter(Boolean)
            .map(String)
        ),
      ];

      if (!questionIds.length) {
        return response(res, {
          nodes: [],
        });
      }

      // --------------------------------------------------
      // 2. Get topic mappings for those questions
      // --------------------------------------------------
      const {
        data: topicRows,
        error: topicsError,
      } = await supabaseAdmin
        .from('question_topics')
        .select('topic_id')
        .in(
          'question_id',
          questionIds
        );

      if (topicsError)
        throw topicsError;

      const topicIds = [
        ...new Set(
          (topicRows || [])
            .map((row) => row.topic_id)
            .filter(Boolean)
            .map(String)
        ),
      ];

      if (!topicIds.length) {
        return response(res, {
          nodes: [],
        });
      }

      // --------------------------------------------------
      // 3. Load the actual mapped taxonomy nodes
      // --------------------------------------------------
      const {
        data: mappedNodes,
        error: nodesError,
      } = await supabaseAdmin
        .from('taxonomy_nodes')
        .select('*')
        .in('id', topicIds)
        .order('display_order', {
          ascending: true,
        });

      if (nodesError)
        throw nodesError;

      // --------------------------------------------------
      // 4. Include parents of mapped topic nodes
      // --------------------------------------------------
      const nodeMap = new Map(
        (mappedNodes || []).map(
          (node) => [
            String(node.id),
            node,
          ]
        )
      );

      const parentIds = [
        ...new Set(
          (mappedNodes || [])
            .map(
              (node) =>
                node.parent_id
            )
            .filter(Boolean)
            .map(String)
        ),
      ];

      if (parentIds.length) {
        const {
          data: parentNodes,
          error: parentsError,
        } = await supabaseAdmin
          .from('taxonomy_nodes')
          .select('*')
          .in(
            'id',
            parentIds
          );

        if (parentsError)
          throw parentsError;

        for (const node of
          parentNodes || []) {
          nodeMap.set(
            String(node.id),
            node
          );
        }
      }

      // --------------------------------------------------
      // 5. Calculate question counts per taxonomy node
      // --------------------------------------------------
      const questionCountMap =
        new Map();

      for (const row of
        topicRows || []) {
        const topicId =
          String(row.topic_id);

        questionCountMap.set(
          topicId,
          (questionCountMap.get(
            topicId
          ) || 0) + 1
        );
      }

      // --------------------------------------------------
      // 6. Return only relevant nodes
      // --------------------------------------------------
      const nodes = [
        ...nodeMap.values(),
      ]
        .sort(
          (a, b) =>
            Number(
              a.display_order || 0
            ) -
            Number(
              b.display_order || 0
            )
        )
        .map((row) => ({
          id: row.id,
          parentId: row.parent_id,
          subjectId: row.subject_id,
          examId: row.exam_id,
          name: row.name,
          nodeType: row.node_type,
          slug: row.slug,
          displayOrder:
            row.display_order,

          // Number of questions in this
          // selected set directly mapped
          // to this taxonomy node.
          questionCount:
            questionCountMap.get(
              String(row.id)
            ) || 0,
        }));

      return response(res, {
        nodes,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'taxonomy_error'
      );
    }
  }
);

app.get(
  '/api/subjects/taxonomy',
  async (req, res) => {
    try {
      const { data, error: dbError } = await supabaseAdmin
        .from('taxonomy_nodes')
        .select('*')
        .order('display_order', { ascending: true });

      if (dbError) throw dbError;

      return response(res, {
        nodes: (data || []).map((row) => ({
          id: row.id,
          parentId: row.parent_id,
          subjectId: row.subject_id,
          examId: row.exam_id,
          name: row.name,
          nodeType: row.node_type,
          slug: row.slug,
          displayOrder: row.display_order,
        })),
      });
    } catch (e) {
      return error(res, 500, e.message, 'subjects_taxonomy_error');
    }
  }
);

/*
|--------------------------------------------------------------------------
| SCORING PATTERNS (user app: "Scoring Pattern" drop-down)
|--------------------------------------------------------------------------
| Active patterns, highlighted ones first (the app shows a star on them).
*/

app.get(
  '/api/scoring-patterns',
  async (req, res) => {
    try {
      // one entry per exam that has a score pattern; starred (highlighted) exams first
      return response(res, { patterns: await listExamScoringEntries() });
    } catch (e) {
      return error(res, 500, e.message, 'scoring_patterns_error');
    }
  }
);

/*
|--------------------------------------------------------------------------
| MODE RULES
|--------------------------------------------------------------------------
*/

app.get(
  '/api/mode-rules/resolve',
  async (req, res) => {
    try {
      const mode =
        req.query.mode || 'practice';

      const { data, error: dbError } =
        await supabaseAdmin
          .from('mode_rules')
          .select('*')
          .eq('mode', mode)
          .maybeSingle();

      if (dbError) throw dbError;

      if (!data) {
        return response(res, {
          rule: {
            id: 'default-rule',
            source: 'supabase',
            mode,

            minQuestions: 1,
            maxQuestions: 30,

            timerType: 'none',

            allowResume: true,
            allowSkip: true,
            allowInstantFeedback: true,
            allowExplanation: true,
          },
        });
      }

      return response(res, {
        rule: {
          id: data.id,
          source: data.source,
          mode: data.mode,

          minQuestions:
            data.min_questions,
          maxQuestions:
            data.max_questions,

          timerType:
            data.timer_type,

          allowResume:
            data.allow_resume,
          allowSkip:
            data.allow_skip,
          allowInstantFeedback:
            data.allow_instant_feedback,
          allowExplanation:
            data.allow_explanation,
        },
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'mode_rules_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| PRACTICE BUILDER
|--------------------------------------------------------------------------
*/

app.post(
  '/api/practice-builder/metadata',
  auth,
  async (req, res) => {
    try {
      const examId =
        req.body?.examId ||
        'jee-main';

      const mode =
        req.body?.mode ||
        'practice';

      // Support both:
      // { setId: "..." }
      // and
      // { setIds: ["...", "..."] }
      const requestedSetIds = Array.isArray(
        req.body?.setIds
      )
        ? req.body.setIds
            .map((id) => String(id).trim())
            .filter(Boolean)
        : req.body?.setId
        ? [String(req.body.setId).trim()]
        : [];

      const [
        setsResult,
        subjectsResult,
        rulesResult,
      ] = await Promise.all([
        supabaseAdmin
          .from('sets')
          .select('*')
          .eq('exam_id', examId)
          .eq('is_published', true),

        supabaseAdmin
          .from('subjects')
          .select('*')
          .eq('exam_id', examId)
          .order('display_order', {
            ascending: true,
          }),

        supabaseAdmin
          .from('mode_rules')
          .select('*')
          .eq('mode', mode)
          .maybeSingle(),
      ]);

      if (setsResult.error)
        throw setsResult.error;

      if (subjectsResult.error)
        throw subjectsResult.error;

      if (rulesResult.error)
        throw rulesResult.error;

      const allSets =
        setsResult.data || [];

      const subjects =
        subjectsResult.data || [];

      const rule =
        rulesResult.data || null;

      /*
       * If setIds were supplied, only those
       * published sets are used.
       *
       * Otherwise preserve the old behaviour:
       * all published sets for the exam.
       */
      const selectedSets =
        requestedSetIds.length
          ? allSets.filter((set) =>
              requestedSetIds.includes(
                String(set.id)
              )
            )
          : allSets;

      const selectedSetIds =
        selectedSets.map((set) =>
          String(set.id)
        );

      /*
       * --------------------------------------------------
       * SELECTED SET QUESTIONS
       * --------------------------------------------------
       *
       * set_questions:
       *   set_id
       *   question_id
       *
       * This makes taxonomy depend on the actual
       * selected sets instead of the complete exam.
       */

      let questionIds = [];

      if (selectedSetIds.length) {
        const {
          data: setQuestionRows,
          error: setQuestionsError,
        } = await supabaseAdmin
          .from('set_questions')
          .select(
            'set_id, question_id'
          )
          .in(
            'set_id',
            selectedSetIds
          );

        if (setQuestionsError)
          throw setQuestionsError;

        questionIds = [
          ...new Set(
            (setQuestionRows || [])
              .map(
                (row) =>
                  row.question_id
              )
              .filter(Boolean)
              .map(String)
          ),
        ];
      }

      /*
       * --------------------------------------------------
       * QUESTION TOPICS
       * --------------------------------------------------
       *
       * question_topics connects questions to
       * taxonomy_nodes.
       */

      let topicRows = [];

      if (questionIds.length) {
        const {
          data,
          error: topicsError,
        } = await supabaseAdmin
          .from('question_topics')
          .select(
            'question_id, topic_id'
          )
          .in(
            'question_id',
            questionIds
          );

        if (topicsError)
          throw topicsError;

        topicRows = data || [];
      }

      const topicIds = [
        ...new Set(
          topicRows
            .map(
              (row) =>
                row.topic_id
            )
            .filter(Boolean)
            .map(String)
        ),
      ];

      /*
       * --------------------------------------------------
       * TAXONOMY NODES
       * --------------------------------------------------
       */

      let taxonomyRows = [];

      if (topicIds.length) {
        const {
          data: mappedNodes,
          error: taxonomyError,
        } = await supabaseAdmin
          .from('taxonomy_nodes')
          .select('*')
          .in('id', topicIds);

        if (taxonomyError)
          throw taxonomyError;

        taxonomyRows =
          mappedNodes || [];
      }

      /*
       * Add parent nodes when required so the
       * hierarchy remains complete.
       */

      const taxonomyMap =
        new Map();

      for (const row of taxonomyRows) {
        taxonomyMap.set(
          String(row.id),
          row
        );
      }

      const parentIds = [
        ...new Set(
          taxonomyRows
            .map(
              (row) =>
                row.parent_id
            )
            .filter(Boolean)
            .map(String)
        ),
      ];

      if (parentIds.length) {
        const {
          data: parentNodes,
          error: parentsError,
        } = await supabaseAdmin
          .from('taxonomy_nodes')
          .select('*')
          .in(
            'id',
            parentIds
          );

        if (parentsError)
          throw parentsError;

        for (const row of
          parentNodes || []) {
          taxonomyMap.set(
            String(row.id),
            row
          );
        }
      }

      /*
       * --------------------------------------------------
       * QUESTION COUNT PER TAXONOMY NODE
       * --------------------------------------------------
       *
       * Use a Set per node so the same question cannot
       * accidentally increase a node's count twice.
       */

      const nodeQuestionMap =
        new Map();

      for (const row of topicRows) {
        const topicId =
          String(row.topic_id);

        const questionId =
          String(row.question_id);

        if (!nodeQuestionMap.has(
          topicId
        )) {
          nodeQuestionMap.set(
            topicId,
            new Set()
          );
        }

        nodeQuestionMap
          .get(topicId)
          .add(questionId);
      }

      /*
       * Convert Set sizes to normal counts.
       */

      const questionCountMap =
        new Map();

      for (
        const [
          nodeId,
          questionSet,
        ] of nodeQuestionMap
      ) {
        questionCountMap.set(
          nodeId,
          questionSet.size
        );
      }

      /*
       * --------------------------------------------------
       * FINAL TAXONOMY
       * --------------------------------------------------
       */

      let taxonomyNodes = [];

      if (requestedSetIds.length) {
        /*
         * Selected-set mode:
         * return only taxonomy relevant to
         * selected set questions.
         */
        taxonomyNodes = [
          ...taxonomyMap.values(),
        ];
      } else {
        /*
         * No selected set:
         * preserve the old behaviour by returning
         * the exam's subjects.
         */
        taxonomyNodes =
          subjects;
      }

      taxonomyNodes =
        taxonomyNodes
          .sort(
            (a, b) =>
              Number(
                a.display_order || 0
              ) -
              Number(
                b.display_order || 0
              )
          )
          .map((row) => ({
            id: row.id,
            parentId:
              row.parent_id ||
              null,
            subjectId:
              row.subject_id ||
              null,
            name: row.name,
            examId:
              row.exam_id ||
              examId,
            questionCount:
              requestedSetIds.length
                ? (
                    questionCountMap.get(
                      String(row.id)
                    ) || 0
                  )
                : (
                    row.question_count ||
                    0
                  ),
            nodeType:
              row.node_type,
            slug:
              row.slug,
            displayOrder:
              row.display_order,
          }));

      /*
       * --------------------------------------------------
       * QUESTION POOL COUNT
       * --------------------------------------------------
       *
       * When sets are explicitly selected, count only
       * questions inside those sets.
       *
       * Otherwise preserve old behaviour.
       */

      const totalQuestions =
        requestedSetIds.length
          ? questionIds.length
          : allSets.reduce(
              (sum, set) =>
                sum +
                Number(
                  set.total_questions ||
                    0
                ),
              0
            );

      return response(res, {
        examId,

        sets: selectedSets.map(
          (row) => ({
            id: row.id,
            name: row.name,
            examId:
              row.exam_id,
            examName:
              row.exam_name,
            setType:
              row.set_type,
            year:
              row.year,
            totalQuestions:
              row.total_questions,
            isFree:
              row.is_free,
            isPublished:
              row.is_published,
            accessStatus:
              row.access_status,
          })
        ),

        examStrategies: (await listExamScoringEntries()).map((r) => ({
          ...r,
          code: String(r.examName || '').toUpperCase().replace(/[^A-Z0-9]+/g, '_'),
        })),

        taxonomyNodes,

        setPoolQuestions:
          totalQuestions,

        availableQuestions:
          totalQuestions,

        maxQuestions:
          rule?.max_questions ||
          30,

        hasPremium: false,

        modeRule: {
          source:
            rule?.source ||
            'supabase',

          mode:
            rule?.mode ||
            mode,

          minQuestions:
            rule?.min_questions ||
            1,

          maxQuestions:
            rule?.max_questions ||
            30,

          timerType:
            rule?.timer_type ||
            'none',

          allowResume:
            rule?.allow_resume ??
            true,

          allowSkip:
            rule?.allow_skip ??
            true,

          allowInstantFeedback:
            rule?.allow_instant_feedback ??
            true,

          allowExplanation:
            rule?.allow_explanation ??
            true,
        },
      });
    } catch (e) {
      console.error(
        '[practice-builder/metadata]',
        e
      );

      return error(
        res,
        500,
        e.message,
        'practice_builder_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| REVISION SUMMARY
|--------------------------------------------------------------------------
*/

app.get(
  '/api/revision/summary',
  auth,
  async (req, res) => {
    try {
      return response(
        res,
        await revisionSummary(
          req.user.id
        )
      );
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'revision_summary_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| REVISION QUEUE
|--------------------------------------------------------------------------
*/

app.get(
  '/api/revision/queue',
  auth,
  async (req, res) => {
    try {
      const sources = String(
        req.query.sources || 'wrong'
      )
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);

      const questions = await queueFor(
        req.user.id,
        sources
      );

      return response(res, {
        questions,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'revision_queue_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| REVISION MARK
|--------------------------------------------------------------------------
*/

app.post(
  '/api/revision/mark',
  auth,
  async (req, res) => {
    try {
      const {
        questionId,
        marked,
      } = req.body || {};

      if (!questionId) {
        return error(
          res,
          400,
          'questionId is required.'
        );
      }

      const { data: question } =
        await supabaseAdmin
          .from('questions')
          .select('id')
          .eq(
            'question_id',
            questionId
          )
          .maybeSingle();

      if (!question) {
        return error(
          res,
          400,
          'Unknown questionId.'
        );
      }

      const enabled =
        marked === true;

      const { error: markError } =
        await supabaseAdmin
          .from('revision_marks')
          .upsert(
            {
              user_id: req.user.id,
              question_id: question.id,
              marked: enabled,
              updated_at: now(),
            },
            {
              onConflict:
                'user_id,question_id',
            }
          );

      if (markError) throw markError;

      if (enabled) {
        const { error } =
          await supabaseAdmin
            .from('revision_questions')
            .upsert(
              {
                user_id: req.user.id,
                question_id: question.id,
                source: 'manual',
              },
              {
                onConflict:
                  'user_id,question_id,source',
              }
            );

        if (error) throw error;
      } else {
        await supabaseAdmin
          .from('revision_questions')
          .delete()
          .eq('user_id', req.user.id)
          .eq(
            'question_id',
            question.id
          )
          .eq('source', 'manual');
      }

      return response(res, {
        questionId,
        userId: req.user.id,
        marked: enabled,

        row: {
          questionId,
          userId: req.user.id,
          marked: enabled,
        },
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'revision_mark_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| BOOKMARKS
|--------------------------------------------------------------------------
*/

app.post(
  '/api/bookmarks',
  auth,
  async (req, res) => {
    try {
      const {
        questionId,
        bookmarked,
      } = req.body || {};

      if (!questionId) {
        return error(
          res,
          400,
          'questionId is required.'
        );
      }

      const { data: question } =
        await supabaseAdmin
          .from('questions')
          .select('id')
          .eq(
            'question_id',
            questionId
          )
          .maybeSingle();

      if (!question) {
        return error(
          res,
          400,
          'Unknown questionId.'
        );
      }

      const enabled =
        bookmarked === true;

      if (enabled) {
        const { error } =
          await supabaseAdmin
            .from('bookmarks')
            .upsert(
              {
                user_id: req.user.id,
                question_id: question.id,
              },
              {
                onConflict:
                  'user_id,question_id',
              }
            );

        if (error) throw error;
      } else {
        const { error } =
          await supabaseAdmin
            .from('bookmarks')
            .delete()
            .eq(
              'user_id',
              req.user.id
            )
            .eq(
              'question_id',
              question.id
            );

        if (error) throw error;
      }

      return response(res, {
        questionId,
        bookmarked: enabled,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'bookmark_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| REVISION SESSION
|--------------------------------------------------------------------------
*/

app.post(
  '/api/revision/session',
  auth,
  async (req, res) => {
    try {
      const sources =
        Array.isArray(req.body?.sources) &&
        req.body.sources.length
          ? req.body.sources
          : ['wrong'];

      const limit = Math.min(
        Math.max(
          number(req.body?.limit, 50),
          1
        ),
        50
      );

      const questions = (
        await queueFor(
          req.user.id,
          sources
        )
      ).slice(0, limit);

      if (!questions.length) {
        return error(
          res,
          400,
          'No revision questions available.',
          'revision_empty'
        );
      }

      const session =
        await makeSession(
          req.user.id,

          questions.map(
            (q) => q.id
          ),

          'review',
          'revision',

          req.body || {}
        );

      return response(res, {
        session,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'revision_session_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| ANALYTICS
|--------------------------------------------------------------------------
*/

app.get(
  '/api/analytics/learning',
  auth,
  async (req, res) => {
    try {
      const userId =
        req.user.id;

      const [
        sessionsResult,
        weakResult,
      ] = await Promise.all([
        supabaseAdmin
          .from('sessions')
          .select('*')
          .eq('user_id', userId)
          .order('created_at', {
            ascending: false,
          }),

        supabaseAdmin
          .from('weak_topics')
          .select(`
            *,
            question:questions(
              question_id
            )
          `)
          .eq('user_id', userId),
      ]);

      if (sessionsResult.error)
        throw sessionsResult.error;

      if (weakResult.error)
        throw weakResult.error;

      const sessions =
        sessionsResult.data || [];

      const completed =
        sessions.filter(
          (s) =>
            s.status === 'COMPLETED'
        );

      const percentages =
        completed
          .map((s) =>
            Number(
              s.percentage || 0
            )
          );

      const average =
        percentages.length
          ? Math.round(
              percentages.reduce(
                (a, b) => a + b,
                0
              ) /
                percentages.length
            )
          : 0;

      const totalCorrect =
        completed.reduce(
          (sum, s) => sum + Number(s.total_correct || 0),
          0
        );

      const totalWrong =
        completed.reduce(
          (sum, s) => sum + Number(s.total_wrong || 0),
          0
        );

      const totalAnswered = totalCorrect + totalWrong;

      const modeMap = new Map();
      for (const session of completed) {
        const key = session.mode || 'practice';
        const current = modeMap.get(key) || {
          mode: key,
          sessions: 0,
          totalQuestions: 0,
          percentageTotal: 0,
          scoreTotal: 0,
        };
        current.sessions += 1;
        current.totalQuestions += Number(session.total_questions || 0);
        current.percentageTotal += Number(session.percentage || 0);
        current.scoreTotal += Number(session.score || 0);
        modeMap.set(key, current);
      }

      const modeWisePerformance = [...modeMap.values()].map((item) => ({
        mode: item.mode,
        sessions: item.sessions,
        averagePercentage:
          item.sessions > 0
            ? Number((item.percentageTotal / item.sessions).toFixed(2))
            : 0,
        averageScore:
          item.sessions > 0
            ? Number((item.scoreTotal / item.sessions).toFixed(2))
            : 0,
        totalQuestions: item.totalQuestions,
      }));

      const weakTopics =
        (weakResult.data || []).map(
          (row) => ({
            questionId:
              row.question?.question_id ||
              null,

            topic:
              row.topic_name ||
              row.topic_id ||
              'Unknown',

            score:
              row.score !== null
                ? Number(row.score)
                : null,
          })
        );

      return response(res, {
        analytics: {
          // Attempts means answered questions, matching the mobile UI.
          totalAttempts:
            totalAnswered,

          correctAttempts:
            totalCorrect,

          // Mobile UI renders this value directly as a percentage.
          correctRate:
            totalAnswered
              ? Number(((totalCorrect / totalAnswered) * 100).toFixed(2))
              : 0,

          completedSessions:
            completed.length,

          recentAveragePercentage:
            average,

          weakTopics,

          topWeakSubjects: [],

          modeWisePerformance,

          recentScoreTrend:
            completed
              .slice(0, 10)
              .reverse()
              .map((s, index) => ({
                sessionId: s.id,
                label: `S${index + 1}`,

                mode: s.mode,

                percentage:
                  Number(
                    s.percentage || 0
                  ),

                score:
                  Number(
                    s.score || 0
                  ),

                submittedAt:
                  s.submitted_at,
              })),

          lastSessions:
            sessions
              .slice(0, 5)
              .map(
                historyFromSession
              ),
        },
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'analytics_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| SESSIONS - HISTORY
|--------------------------------------------------------------------------
*/

app.get(
  '/api/sessions',
  auth,
  async (req, res) => {
    try {
      let query = supabaseAdmin
        .from('sessions')
        .select('*')
        .eq('user_id', req.user.id)
        .order('created_at', {
          ascending: false,
        });

      if (req.query.status) {
        query = query.eq(
          'status',
          req.query.status
        );
      }

      const { data, error: dbError } =
        await query;

      if (dbError) throw dbError;

      let rows = data || [];
      const reopened = rows.filter(reopenedAfterSubmit);

      if (reopened.length) {
        try {
          await restoreSubmittedSessions(
            reopened.map((row) => row.id),
            req.user.id
          );

          const fixed = new Set(
            reopened.map((row) => row.id)
          );

          rows = rows
            .map((row) =>
              fixed.has(row.id)
                ? {
                    ...row,
                    status: 'COMPLETED',
                    is_submitted: true,
                  }
                : row
            )
            .filter(
              (row) =>
                !req.query.status ||
                row.status === req.query.status
            );
        } catch (e) {
          console.error('Session restore error:', e);
        }
      }

      return response(res, {
        sessions: rows.map(
          historyFromSession
        ),
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'sessions_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| CREATE SESSION
|--------------------------------------------------------------------------
*/

app.post(
  '/api/sessions',
  auth,
  async (req, res) => {
    try {
      const limit = Math.min(
        Math.max(
          number(
            req.body?.limit,
            10
          ),
          1
        ),
        30
      );

      let questionIds = [];

      /*
       * If setId is provided, use questions
       * belonging to that set.
       */
      if (req.body?.setId) {
        const { data, error: dbError } =
          await supabaseAdmin
            .from('set_questions')
            .select(`
              question_id,
              position
            `)
            .eq(
              'set_id',
              req.body.setId
            )
            .order('position', {
              ascending: true,
            })
            .limit(limit);

        if (dbError) throw dbError;

        questionIds =
          (data || []).map(
            (row) =>
              row.question_id
          );
      } else {
        /*
         * Fallback: latest questions.
         */
        const { data, error: dbError } =
          await supabaseAdmin
            .from('questions')
            .select('id')
            .order('created_at', {
              ascending: true,
            })
            .limit(limit);

        if (dbError) throw dbError;

        questionIds =
          (data || []).map(
            (row) => row.id
          );
      }

      if (!questionIds.length) {
        return error(
          res,
          400,
          'No questions available.',
          'no_questions'
        );
      }

      const session =
        await makeSession(
          req.user.id,
          questionIds,
          req.body?.mode ||
            'practice',
          req.body?.sessionType ||
            'set_based',
          req.body || {}
        );

      return response(res, {
        session,
      });
    } catch (e) {
      console.error(e);

      return error(
        res,
        500,
        e.message,
        'session_create_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| GET SESSION
|--------------------------------------------------------------------------
*/

app.get(
  '/api/sessions/:sessionId',
  auth,
  async (req, res) => {
    try {
      const session =
        await loadSession(
          req.params.sessionId,
          req.user.id
        );

      if (!session) {
        return error(
          res,
          404,
          'Session not found.',
          'session_not_found'
        );
      }

      return response(res, {
        session,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'session_get_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| ANSWER SESSION QUESTION
|--------------------------------------------------------------------------
*/

app.post(
  '/api/sessions/:sessionId/answer',
  auth,
  async (req, res) => {
    try {
      const { data: session } =
        await supabaseAdmin
          .from('sessions')
          .select(
            'id,status,is_submitted'
          )
          .eq(
            'id',
            req.params.sessionId
          )
          .eq(
            'user_id',
            req.user.id
          )
          .maybeSingle();

      if (!session) {
        return error(
          res,
          404,
          'Session not found.',
          'session_not_found'
        );
      }

      if (
        session.is_submitted ||
        session.status === 'COMPLETED'
      ) {
        return error(
          res,
          400,
          'Session has already been submitted.',
          'session_completed'
        );
      }

      const updated =
        await applyAnswer(
          req.params.sessionId,
          req.user.id,
          req.body || {}
        );

      return response(res, {
        session: updated,
      });
    } catch (e) {
      console.error('Answer endpoint error:', e);
      return error(
        res,
        400,
        e.message || 'Unable to save answer.',
        'answer_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| SUBMIT SESSION
|--------------------------------------------------------------------------
*/

app.post(
  '/api/sessions/:sessionId/submit',
  auth,
  async (req, res) => {
    try {
      // submitSession checks that the session is this user's (null = not found).
      const result =
        await submitSession(
          req.params.sessionId,
          req.user.id
        );

      if (!result) {
        return error(
          res,
          404,
          'Session not found.',
          'session_not_found'
        );
      }

      return response(res, {
        session: result,
      });
    } catch (e) {
      console.error(e);

      return error(
        res,
        500,
        e.message,
        'session_submit_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| RESUME SESSION
|--------------------------------------------------------------------------
*/

app.post(
  '/api/sessions/:sessionId/resume',
  auth,
  async (req, res) => {
    try {
      const { data: current, error: findError } =
        await supabaseAdmin
          .from('sessions')
          .select('id,status,is_submitted,submitted_at')
          .eq(
            'id',
            req.params.sessionId
          )
          .eq(
            'user_id',
            req.user.id
          )
          .maybeSingle();

      if (findError) throw findError;

      if (reopenedAfterSubmit(current)) {
        await restoreSubmittedSessions(
          [current.id],
          req.user.id
        );

        return response(res, {
          session: await loadSession(
            current.id,
            req.user.id
          ),
        });
      }

      if (!current) {
        return error(
          res,
          404,
          'Session not found.',
          'session_not_found'
        );
      }

      // A submitted test is never opened again: it used to be put back to
      // IN_PROGRESS here, so a finished test came back as "Ongoing" on the Hub.
      // It is sent back as it is (with its result).
      if (
        current.is_submitted ||
        current.status === 'COMPLETED'
      ) {
        return response(res, {
          session: await loadSession(
            current.id,
            req.user.id
          ),
        });
      }

      const { data: session, error: dbError } =
        await supabaseAdmin
          .from('sessions')
          .update({
            status: 'IN_PROGRESS',
            is_submitted: false,
            last_activity_at: now(),
          })
          .eq(
            'id',
            current.id
          )
          .eq(
            'user_id',
            req.user.id
          )
          .select('*')
          .maybeSingle();

      if (dbError) throw dbError;

      if (!session) {
        return error(
          res,
          404,
          'Session not found.',
          'session_not_found'
        );
      }

      const fullSession =
        await loadSession(
          session.id,
          req.user.id
        );

      return response(res, {
        session: fullSession,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'session_resume_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| REMOVE ALL UNFINISHED SESSIONS
|--------------------------------------------------------------------------
| Ongoing Tests page, "Dismiss all": every test of this user that is still in
| progress is removed (found here on the server, so none is left behind even
| if the app's list was old). Submitted tests always stay.
*/

app.post(
  '/api/sessions/discard-unfinished',
  auth,
  async (req, res) => {
    try {
      const { data: rows, error: findError } =
        await supabaseAdmin
          .from('sessions')
          .select('id,status,is_submitted,submitted_at')
          .eq('user_id', req.user.id)
          .eq('status', 'IN_PROGRESS');

      if (findError) throw findError;

      const open = (rows || []).filter(
        (row) => row.is_submitted !== true
      );

      // A test that was submitted before keeps its result (back to COMPLETED).
      const restored = open
        .filter(reopenedAfterSubmit)
        .map((row) => row.id);

      const ids = open
        .filter((row) => !reopenedAfterSubmit(row))
        .map((row) => row.id);

      await restoreSubmittedSessions(
        restored,
        req.user.id
      );

      await deleteUnfinishedSessions(
        ids,
        req.user.id
      );

      return response(res, {
        removed: ids.length + restored.length,
        ids: [...ids, ...restored],
        restored,
      });
    } catch (e) {
      console.error('Session discard-all error:', e);

      return error(
        res,
        500,
        e.message || 'Unable to remove the tests.',
        'session_discard_all_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| REMOVE AN UNFINISHED SESSION
|--------------------------------------------------------------------------
| The cross on the Hub "Ongoing Test" card: the user does not want to finish
| this test. Only unfinished sessions can be removed (a submitted test, its
| result and its history always stay).
*/

app.post(
  '/api/sessions/:sessionId/discard',
  auth,
  async (req, res) => {
    try {
      const { data: session, error: findError } =
        await supabaseAdmin
          .from('sessions')
          .select('id,status,is_submitted,submitted_at')
          .eq(
            'id',
            req.params.sessionId
          )
          .eq(
            'user_id',
            req.user.id
          )
          .maybeSingle();

      if (findError) throw findError;

      if (reopenedAfterSubmit(session)) {
        // Submitted before: leaves the ongoing list, its result is kept.
        await restoreSubmittedSessions(
          [session.id],
          req.user.id
        );

        return response(res, {
          removed: true,
          id: session.id,
          restored: true,
        });
      }

      if (!session) {
        return error(
          res,
          404,
          'Session not found.',
          'session_not_found'
        );
      }

      if (
        session.is_submitted ||
        session.status === 'COMPLETED'
      ) {
        return error(
          res,
          400,
          'A submitted test cannot be removed.',
          'session_completed'
        );
      }

      await deleteUnfinishedSession(
        session.id,
        req.user.id
      );

      return response(res, {
        removed: true,
        id: session.id,
      });
    } catch (e) {
      console.error('Session discard error:', e);

      return error(
        res,
        500,
        e.message || 'Unable to remove this test.',
        'session_discard_error'
      );
    }
  }
);

/*
|--------------------------------------------------------------------------
| ORDER INTENT
|--------------------------------------------------------------------------
*/

app.post(
  '/api/orders/create-intent',
  auth,
  async (req, res) => {
    try {
      const {
        items = [],
      } = req.body || {};

      const { data, error: dbError } =
        await supabaseAdmin
          .from('order_intents')
          .insert({
            user_id: req.user.id,
            status: 'CREATED',
            items,
            payment_url: null,
          })
          .select('*')
          .single();

      if (dbError) throw dbError;

      return response(res, {
        id: data.id,
        status: data.status,
        paymentUrl: data.payment_url,
        message:
          'Supabase order intent created.',
        items: data.items,
        createdAt: data.created_at,
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'order_error'
      );
    }
  }
);


/*
|--------------------------------------------------------------------------
| DEBUG WORKFLOW
|--------------------------------------------------------------------------
*/

app.get(
  '/api/debug/workflow',
  auth,
  async (req, res) => {
    try {
      const userId =
        req.user.id;

      const [
        summary,
        revisionResult,
        bookmarksResult,
        marksResult,
        wrongResult,
        weakResult,
        sessionsResult,
      ] = await Promise.all([
        revisionSummary(userId),

        supabaseAdmin
          .from('revision_questions')
          .select(
            'question_id,source,created_at'
          )
          .eq(
            'user_id',
            userId
          ),

        supabaseAdmin
          .from('bookmarks')
          .select(
            'question_id,created_at'
          )
          .eq(
            'user_id',
            userId
          ),

        supabaseAdmin
          .from('revision_marks')
          .select(
            'question_id,marked'
          )
          .eq(
            'user_id',
            userId
          ),

        supabaseAdmin
          .from('wrong_questions')
          .select(
            'question_id,attempt_count,last_wrong_at'
          )
          .eq(
            'user_id',
            userId
          ),

        supabaseAdmin
          .from('weak_topics')
          .select('*')
          .eq(
            'user_id',
            userId
          ),

        supabaseAdmin
          .from('sessions')
          .select('*')
          .eq(
            'user_id',
            userId
          )
          .order('created_at', {
            ascending: false,
          }),
      ]);

      const results = [
        revisionResult,
        bookmarksResult,
        marksResult,
        wrongResult,
        weakResult,
        sessionsResult,
      ];

      for (const result of results) {
        if (result.error) {
          throw result.error;
        }
      }

      return response(res, {
        summary,

        revision:
          revisionResult.data || [],

        bookmarks:
          bookmarksResult.data || [],

        flagged:
          marksResult.data || [],

        wrong:
          wrongResult.data || [],

        weakTopics:
          weakResult.data || [],

        sessions:
          (sessionsResult.data || [])
            .map(historyFromSession),
      });
    } catch (e) {
      return error(
        res,
        500,
        e.message,
        'debug_error'
      );
    }
  }
);


/*
|--------------------------------------------------------------------------
| Notifications (push via Firebase)
|--------------------------------------------------------------------------
| App (signed-in user):
|   POST /api/notifications/device          register this phone's FCM token
|   POST /api/notifications/device/remove   forget the token (on logout)
| Admin:
|   GET    /api/admin/notifications            history and scheduled list
|   GET    /api/admin/notifications/stats      device count and Firebase status
|   POST   /api/admin/notifications            create (send now or schedule)
|   POST   /api/admin/notifications/:id/send   send now
|   POST   /api/admin/notifications/:id/cancel cancel a scheduled one
|   DELETE /api/admin/notifications/:id        delete (not while sending)
*/

const NOTIFICATION_TARGETS = new Set(['all', 'user', 'topic']);
const NOTIFICATION_STATUSES = new Set(['scheduled', 'sending', 'sent', 'failed', 'cancelled']);

function mapNotification(row) {
  return {
    id: row.id,
    title: row.title,
    body: row.body,
    imageUrl: row.image_url || null,
    targetType: row.target_type,
    targetValue: row.target_value || null,
    route: row.route || null,
    status: row.status,
    scheduledAt: row.scheduled_at || null,
    sentAt: row.sent_at || null,
    successCount: row.success_count || 0,
    failureCount: row.failure_count || 0,
    errorMessage: row.error_message || null,
    createdByEmail: row.created_by_email || null,
    createdAt: row.created_at,
  };
}

function notificationText(value, field, max) {
  const text = String(value ?? '').trim();
  if (!text) {
    const err = new Error(`${field} is required.`);
    err.status = 400;
    err.code = 'notification_invalid';
    throw err;
  }
  if (text.length > max) {
    const err = new Error(`${field} must be ${max} characters or less.`);
    err.status = 400;
    err.code = 'notification_invalid';
    throw err;
  }
  return text;
}

app.post('/api/notifications/device', auth, async (req, res) => {
  try {
    const token = String(req.body?.token || '').trim();
    if (token.length < 20 || token.length > 4096) {
      return error(res, 400, 'A valid device token is required.', 'token_invalid');
    }

    const { error: dbError } = await supabaseAdmin
      .from('device_tokens')
      .upsert(
        {
          token,
          user_id: req.user.id,
          platform: optionalText(req.body?.platform),
          app_version: optionalText(req.body?.appVersion),
          active: true,
          last_seen_at: now(),
          updated_at: now(),
        },
        { onConflict: 'token' }
      );

    if (dbError) return adminFail(res, dbError, 'device_register_failed', 500);
    return response(res, { registered: true });
  } catch (e) {
    return error(res, 500, e.message, 'device_register_failed');
  }
});

app.post('/api/notifications/device/remove', auth, async (req, res) => {
  const token = String(req.body?.token || '').trim();
  if (!token) return error(res, 400, 'Token is required.', 'token_invalid');

  const { error: dbError } = await supabaseAdmin
    .from('device_tokens')
    .update({ active: false, updated_at: now() })
    .eq('token', token)
    .eq('user_id', req.user.id);

  if (dbError) return adminFail(res, dbError, 'device_remove_failed', 500);
  return response(res, { removed: true });
});

app.get('/api/admin/notifications', adminAuth, async (req, res) => {
  const page = Math.max(1, number(req.query.page, 1));
  const limit = Math.min(100, Math.max(1, number(req.query.limit, 20)));
  const status = String(req.query.status || '').trim();

  let query = supabaseAdmin
    .from('notifications')
    .select('*', { count: 'exact' })
    .order('created_at', { ascending: false })
    .range((page - 1) * limit, page * limit - 1);

  if (NOTIFICATION_STATUSES.has(status)) query = query.eq('status', status);

  const { data, error: dbError, count } = await query;
  if (dbError) return adminFail(res, dbError, 'notifications_list_failed', 500);

  return response(res, {
    items: (data || []).map(mapNotification),
    total: count || 0,
    page,
    limit,
  });
});

app.get('/api/admin/notifications/stats', adminAuth, async (req, res) => {
  // Not head:true. A HEAD request returns no error body, so the real Supabase message would be hidden.
  const { count: deviceCount, error: dbError } = await supabaseAdmin
    .from('device_tokens')
    .select('id', { count: 'exact' })
    .eq('active', true)
    .limit(1);

  if (dbError) return adminFail(res, dbError, 'notifications_stats_failed', 500);

  return response(res, {
    activeDevices: deviceCount || 0,
    firebase: push.pushStatus(),
  });
});

app.post('/api/admin/notifications', adminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const title = notificationText(body.title, 'Title', 100);
    const messageBody = notificationText(body.body, 'Message', 500);
    const targetType = String(body.targetType || 'all').trim();

    if (!NOTIFICATION_TARGETS.has(targetType)) {
      return error(res, 400, 'Target must be all, user or topic.', 'notification_invalid');
    }

    let targetValue = null;
    if (targetType === 'user') {
      targetValue = notificationText(body.targetValue, 'User id', 200);
    } else if (targetType === 'topic') {
      targetValue = notificationText(body.targetValue || 'all', 'Topic', 100);
    }

    const sendNow = parseBoolean(body.sendNow, true);
    let scheduledAt = now();

    if (!sendNow) {
      const when = new Date(body.scheduledAt || '');
      if (Number.isNaN(when.getTime())) {
        return error(res, 400, 'Pick a valid date and time for the schedule.', 'notification_invalid');
      }
      if (when.getTime() < Date.now() - 60000) {
        return error(res, 400, 'Scheduled time must be in the future.', 'notification_invalid');
      }
      scheduledAt = when.toISOString();
    }

    const pushState = push.pushStatus();
    if (sendNow && !pushState.configured) {
      return error(res, 503, pushState.error || 'Firebase is not configured.', 'firebase_not_configured');
    }

    const { data: row, error: dbError } = await supabaseAdmin
      .from('notifications')
      .insert({
        title,
        body: messageBody,
        image_url: optionalText(body.imageUrl),
        target_type: targetType,
        target_value: targetValue,
        route: optionalText(body.route),
        status: 'scheduled',
        scheduled_at: scheduledAt,
        created_by_email: req.user?.email || null,
        updated_at: now(),
      })
      .select('*')
      .single();

    if (dbError) return adminFail(res, dbError, 'notification_create_failed', 500);

    if (sendNow) {
      try {
        const sent = await push.claimAndSend(supabaseAdmin, row.id);
        return response(res, mapNotification(sent || row));
      } catch (sendError) {
        return response(res, { ...mapNotification(row), status: 'failed', errorMessage: sendError.message });
      }
    }

    return response(res, mapNotification(row), 201);
  } catch (e) {
    return error(res, e.status || 400, e.message, e.code || 'notification_invalid');
  }
});

app.post('/api/admin/notifications/:id/send', adminAuth, async (req, res) => {
  const notificationId = req.params.id;
  const pushState = push.pushStatus();
  if (!pushState.configured) {
    return error(res, 503, pushState.error || 'Firebase is not configured.', 'firebase_not_configured');
  }

  const { error: resetError } = await supabaseAdmin
    .from('notifications')
    .update({ status: 'scheduled', scheduled_at: now(), error_message: null, updated_at: now() })
    .eq('id', notificationId)
    .in('status', ['failed', 'cancelled', 'scheduled']);

  if (resetError) return adminFail(res, resetError, 'notification_send_failed', 500);

  try {
    const sent = await push.claimAndSend(supabaseAdmin, notificationId);
    if (!sent) {
      return error(res, 409, 'This notification is already being sent or was sent.', 'notification_not_sendable');
    }
    return response(res, mapNotification(sent));
  } catch (e) {
    return error(res, 500, e.message, 'notification_send_failed');
  }
});

app.post('/api/admin/notifications/:id/cancel', adminAuth, async (req, res) => {
  const { data, error: dbError } = await supabaseAdmin
    .from('notifications')
    .update({ status: 'cancelled', updated_at: now() })
    .eq('id', req.params.id)
    .eq('status', 'scheduled')
    .select('*')
    .maybeSingle();

  if (dbError) return adminFail(res, dbError, 'notification_cancel_failed', 500);
  if (!data) return error(res, 409, 'Only scheduled notifications can be cancelled.', 'notification_not_cancellable');
  return response(res, mapNotification(data));
});

app.delete('/api/admin/notifications/:id', adminAuth, async (req, res) => {
  const { data, error: dbError } = await supabaseAdmin
    .from('notifications')
    .delete()
    .eq('id', req.params.id)
    .neq('status', 'sending')
    .select('id');

  if (dbError) return adminFail(res, dbError, 'notification_delete_failed', 500);
  if (!data || !data.length) {
    return error(res, 409, 'Notification is being sent right now or was not found.', 'notification_not_deletable');
  }
  return response(res, { deleted: true });
});


/*
|--------------------------------------------------------------------------
| Error Handler
|--------------------------------------------------------------------------
*/

app.use(
  (err, req, res, next) => {
    console.error(err);

    return error(
      res,
      500,
      process.env.NODE_ENV === 'production'
        ? 'Internal server error.'
        : err.message,
      'internal_error'
    );
  }
);

/*
|--------------------------------------------------------------------------
| Production Safety
|--------------------------------------------------------------------------
*/

if (process.env.NODE_ENV === 'production' && !getAdminEmails().length) {
  throw new Error('ADMIN_EMAILS must be configured in production.');
}

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err);
  if (process.env.NODE_ENV === 'production') {
    process.exit(1);
  }
});

/*
|--------------------------------------------------------------------------
| Server
|--------------------------------------------------------------------------
*/

const server = app.listen(
  PORT,
  HOST,
  () => {
    console.log(
      `PYQ Pulse Unified Express API running on http://${HOST}:${PORT}`
    );

    console.log(
      `Health: http://localhost:${PORT}/health`
    );

    console.log(
      'Storage: Supabase PostgreSQL'
    );

    console.log(
      'Authentication: Supabase Auth'
    );

    push.startScheduler(supabaseAdmin);
  }
);

/*
|--------------------------------------------------------------------------
| Graceful Shutdown
|--------------------------------------------------------------------------
*/

function shutdown(signal) {
  console.log(
    `${signal}: shutting down...`
  );

  server.close(() => {
    process.exit(0);
  });

  setTimeout(
    () => process.exit(1),
    5000
  ).unref();
}

process.on(
  'SIGINT',
  () => shutdown('SIGINT')
);

process.on(
  'SIGTERM',
  () => shutdown('SIGTERM')
);
