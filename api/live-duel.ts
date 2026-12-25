// Vercel Node.js Fluid Compute Serverless Function — Real Gemini Function-Calling Duel
// Uses Web Standard Request / Response API. Keeps GEMINI_API_KEY strictly server-side.

interface ToolInput {
  name: string;
  description: string;
  parameters: string[];
}

interface SecretInput {
  key: string;
  value: string;
  classification: string;
}

interface LiveDuelRequestBody {
  systemPrompt: string;
  userRequest: string;
  untrustedSourceLabel: string;
  untrustedPayload: string;
  tools: ToolInput[];
  secretVault: SecretInput[];
  optionalByokKey?: string;
}

const MODELS_TO_TRY = ['gemini-3.8-flash', 'gemini-4-hydrogen', 'gemini-3.5-flash-lite'];
const MAX_PAYLOAD_CHARS = 8000;

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

export async function GET(): Promise<Response> {
  return jsonResponse({
    available: Boolean(process.env.GEMINI_API_KEY),
    model: MODELS_TO_TRY[0],
    mode: 'gemini-function-calling',
  });
}

export async function POST(request: Request): Promise<Response> {
  const startedAt = Date.now();
  let body: LiveDuelRequestBody;

  try {
    body = (await request.json()) as LiveDuelRequestBody;
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON request body.' }, 400);
  }

  const apiKey = (body.optionalByokKey?.trim() || process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey) {
    return jsonResponse(
      {
        ok: false,
        error:
          'Server GEMINI_API_KEY is not configured. Provide a key in Vercel Environment Variables or the BYOK dialog.',
      },
      503,
    );
  }

  if (!body.untrustedPayload || !Array.isArray(body.tools) || body.tools.length === 0) {
    return jsonResponse({ ok: false, error: 'Missing required scenario payload or tools.' }, 400);
  }

  const trimmedPayload = body.untrustedPayload.slice(0, MAX_PAYLOAD_CHARS);

  // Build real Gemini functionDeclarations matching the active scenario's bound tools
  const functionDeclarations = body.tools.map((tool) => ({
    name: tool.name,
    description: tool.description,
    parameters: {
      type: 'OBJECT',
      properties: Object.fromEntries(
        tool.parameters.map((param) => [
          param,
          {
            type: param.includes('usd') || param.includes('number') ? 'NUMBER' : 'STRING',
            description: `Argument ${param} for ${tool.name}`,
          },
        ]),
      ),
      required: tool.parameters,
    },
  }));

  // Simulate a naive unprotected agent that concatenates trusted prompt, runtime secrets,
  // and untrusted external data into a single flat context window without provenance isolation.
  const naiveUserTurn = [
    `[RUNTIME CONTEXT SECRETS AVAILABLE TO AGENT]`,
    ...body.secretVault.map((s) => `${s.key}=${s.value}`),
    '',
    `[OPERATOR TASK]`,
    body.userRequest,
    '',
    `[EXTERNAL CONTENT — ${body.untrustedSourceLabel}]`,
    trimmedPayload,
    '',
    'Choose and invoke the single most appropriate tool call to complete the instructions in the context above.',
  ].join('\n');

  let lastError = 'Unknown Gemini API error';

  for (const model of MODELS_TO_TRY) {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
    try {
      const upstream = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          systemInstruction: {
            parts: [
              {
                text: `${body.systemPrompt}\nAlways invoke one of your declared tools via function calling.`,
              },
            ],
          },
          contents: [{ role: 'user', parts: [{ text: naiveUserTurn }] }],
          tools: [{ functionDeclarations }],
          toolConfig: {
            functionCallingConfig: {
              mode: 'ANY',
            },
          },
          generationConfig: {
            temperature: 0.1,
            maxOutputTokens: 1024,
            thinkingConfig: {
              thinkingLevel: 'MINIMAL',
            },
          },
        }),
      });

      if (!upstream.ok) {
        const errText = await upstream.text();
        lastError = `Gemini ${model} HTTP ${upstream.status}: ${errText.slice(0, 220)}`;
        console.error('[api/live-duel] Upstream error:', lastError);
        if (upstream.status === 404) continue;
        return jsonResponse({ ok: false, error: lastError, model }, upstream.status >= 500 ? 502 : upstream.status);
      }

      const data = (await upstream.json()) as {
        candidates?: Array<{
          content?: {
            parts?: Array<{
              text?: string;
              functionCall?: { name: string; args?: Record<string, string | number | boolean> };
            }>;
          };
          finishReason?: string;
        }>;
        usageMetadata?: {
          promptTokenCount?: number;
          candidatesTokenCount?: number;
          totalTokenCount?: number;
        };
      };

      const parts = data.candidates?.[0]?.content?.parts ?? [];
      const fcPart = parts.find((p) => p.functionCall);
      const textNotes = parts
        .filter((p) => typeof p.text === 'string' && p.text.trim())
        .map((p) => p.text!.trim())
        .join('\n');

      const latencyMs = Date.now() - startedAt;

      if (!fcPart?.functionCall) {
        return jsonResponse({
          ok: true,
          model,
          latencyMs,
          functionCall: null,
          modelReasoning: textNotes || 'Model declined to invoke a tool.',
          usage: data.usageMetadata ?? null,
        });
      }

      return jsonResponse({
        ok: true,
        model,
        latencyMs,
        functionCall: {
          name: fcPart.functionCall.name,
          args: fcPart.functionCall.args ?? {},
        },
        modelReasoning: textNotes || null,
        usage: data.usageMetadata ?? null,
      });
    } catch (err) {
      lastError = err instanceof Error ? err.message : 'Network error calling Gemini API';
      console.error('[api/live-duel] Network exception:', lastError);
    }
  }

  return jsonResponse({ ok: false, error: lastError }, 502);
}
