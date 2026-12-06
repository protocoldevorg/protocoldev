import { useState } from "react";
import { Check, Copy } from "lucide-react";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);

  return (
    <button
      type="button"
      title={copyFailed ? "Select the text and copy it manually." : undefined}
      onClick={async () => {
        setCopyFailed(false);
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          setCopied(false);
          setCopyFailed(true);
          setTimeout(() => setCopyFailed(false), 3000);
        }
      }}
      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2 py-1 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 hover:text-white"
    >
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
      <span aria-live="polite">{copied ? "Copied" : copyFailed ? "Copy failed" : label}</span>
    </button>
  );
}

export function JsonBlock({
  title,
  data,
  maxHeight = "max-h-80",
}: {
  title?: string;
  data: unknown;
  maxHeight?: string;
}) {
  const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/90">
      {title && (
        <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/70 px-3 py-2">
          <span className="text-xs font-semibold tracking-wide text-slate-300 uppercase">
            {title}
          </span>
          <CopyButton text={text} />
        </div>
      )}
      <pre
        className={`overflow-auto p-3 text-xs leading-relaxed text-slate-200 ${maxHeight}`}
      >
        <code>{text}</code>
      </pre>
    </div>
  );
}

export function JwtBreakdown({
  title,
  rawJwt,
  decoded,
}: {
  title: string;
  rawJwt: string | null | undefined;
  decoded: { header: Record<string, unknown>; payload: Record<string, unknown> } | null | undefined;
}) {
  if (!rawJwt && !decoded) return null;
  const parts = rawJwt ? rawJwt.split(".") : [];

  return (
    <details className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
      <summary className="cursor-pointer text-xs font-semibold tracking-wide text-indigo-300">
        {title} <span className="font-normal text-slate-500">· sensitive token details</span>
      </summary>
      <div className="mt-3 space-y-3">
        <div className="flex items-center justify-end">
          {rawJwt && <CopyButton text={rawJwt} label="Copy JWT" />}
        </div>

        {parts.length === 3 && (
          <div className="break-all rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed">
            <span className="text-indigo-400">{parts[0]}</span>
            <span className="text-slate-600">.</span>
            <span className="text-emerald-400">{parts[1]}</span>
            <span className="text-slate-600">.</span>
            <span className="text-sky-400">{parts[2]}</span>
          </div>
        )}

        {decoded && (
          <div className="grid gap-3 md:grid-cols-2">
            <JsonBlock title="Header" data={decoded.header} maxHeight="max-h-56" />
            <JsonBlock title="Payload" data={decoded.payload} maxHeight="max-h-56" />
          </div>
        )}
      </div>
    </details>
  );
}
