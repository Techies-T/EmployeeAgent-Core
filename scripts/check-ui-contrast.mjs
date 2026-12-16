#!/usr/bin/env node
/**
 * UI Contrast Guard Harness (scripts/check-ui-contrast.mjs)
 *
 * 静的解析によって「白背景＋白文字」「黒背景＋黒文字」「壁紙透過バー上の薄い白背景＋白文字」などの
 * コントラスト事故をビルド前に自動検知するハーネス。
 */
import fs from 'node:fs';
import path from 'node:path';

const SRC_DIR = path.resolve(process.cwd(), 'src');
const TARGET_EXTS = new Set(['.jsx', '.tsx', '.js', '.ts']);
const WALLPAPER_OVERLAY_FILES = new Set([
    'src/components/MenuBar.jsx',
    'src/components/ChangeRoleSwitcher.jsx',
    'src/components/Dock.jsx'
]);

function extractBaseTokens(classSegment) {
    return classSegment
        .trim()
        .split(/\s+/)
        .filter((tok) => tok && !tok.includes(':')); // hover:, dark:, focus: 等の修飾子付きを除外
}

const RULES = [
    {
        id: 'SAME_COLOR_WHITE_ON_WHITE',
        message: '白/極薄背景 (bg-white, bg-slate-50, bg-gray-50) と白文字 (text-white) が同一要素に指定されています。',
        test: (tokens) =>
            tokens.some((t) => /^(?:bg-white|bg-slate-50|bg-gray-50)$/.test(t)) &&
            tokens.includes('text-white')
    },
    {
        id: 'SAME_COLOR_DARK_ON_DARK',
        message: '暗色背景 (bg-slate-900, bg-gray-900, bg-black) と暗色文字 (text-slate-900, text-gray-900, text-black) が同一要素に指定されています。',
        test: (tokens) =>
            tokens.some((t) => /^(?:bg-slate-900|bg-gray-900|bg-black)$/.test(t)) &&
            tokens.some((t) => /^(?:text-slate-900|text-gray-900|text-black)$/.test(t))
    },
    {
        id: 'WALLPAPER_OVERLAY_LOW_CONTRAST',
        message: '壁紙透過UI (MenuBar/Dock/ChangeRole) で薄い白半透明 (bg-white/5..35) + text-white を使うと明るい壁紙上で読めなくなります。bg-slate-900/75 等の暗色ピルを使用してください。',
        test: (tokens, relPath) =>
            WALLPAPER_OVERLAY_FILES.has(relPath) &&
            tokens.some((t) => /^bg-white\/(?:[1-3]?[0-5]|[5-9])$/.test(t)) &&
            tokens.includes('text-white')
    },
    {
        id: 'TRANSLUCENT_TINT_WITH_PALE_TEXT',
        message: 'ライト背景の画面で半透明カラー背景 (bg-*-500/10..30) と淡色文字 (text-*-100/200/300) を使うと文字が読めなくなります。bg-*-50 + text-*-800/900 等の高コントラスト配色を使用してください。',
        test: (tokens, relPath, contextLines) => {
            const isLightSurfaceApp =
                relPath.startsWith('src/apps/SystemSettings/') ||
                relPath.startsWith('src/apps/AuditConsole/');
            if (!isLightSurfaceApp) return false;
            const hasTranslucentTint = tokens.some((t) =>
                /^bg-(?:rose|red|emerald|green|amber|yellow|blue|indigo|purple|sky|cyan|teal|orange|slate|gray)-[45]00\/(?:10|15|20|25|30)$/.test(t)
            );
            const hasPaleText = tokens.some((t) =>
                /^text-(?:rose|red|emerald|green|amber|yellow|blue|indigo|purple|sky|cyan|teal|orange|slate|gray)-(?:100|200|300)$/.test(t)
            );
            if (!hasTranslucentTint || !hasPaleText) return false;
            const insideDarkContainer = /\b(?:bg-(?:slate|gray|zinc|neutral|stone|indigo|blue)-9[05]0|bg-black|from-[a-z]+-9[05]0)\b/.test(contextLines);
            return !insideDarkContainer;
        }
    }
];

function walk(dir, acc = []) {
    if (!fs.existsSync(dir)) return acc;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            walk(full, acc);
        } else if (TARGET_EXTS.has(path.extname(entry.name))) {
            acc.push(full);
        }
    }
    return acc;
}

const files = walk(SRC_DIR);
const violations = [];

for (const file of files) {
    const relPath = path.relative(process.cwd(), file).replace(/\\/g, '/');
    const content = fs.readFileSync(file, 'utf8');
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const classMatches = [...line.matchAll(/className\s*=\s*(?:"([^"]+)"|'([^']+)'|\{`([^`]+)`\})/g)];
        for (const m of classMatches) {
            const cls = m[1] || m[2] || m[3] || '';
            const segments = cls.includes('?') ? cls.split(/[?:]/g) : [cls];
            const contextLines = lines.slice(Math.max(0, i - 25), i + 1).join('\n');
            for (const seg of segments) {
                const tokens = extractBaseTokens(seg);
                for (const rule of RULES) {
                    if (rule.test(tokens, relPath, contextLines)) {
                        violations.push({
                            file: relPath,
                            line: i + 1,
                            rule: rule.id,
                            message: rule.message,
                            snippet: seg.trim().slice(0, 120)
                        });
                    }
                }
            }
        }
    }
}

if (violations.length > 0) {
    console.error(`\n❌ [UI Contrast Harness] ${violations.length} 件の低コントラスト違反を検出しました:\n`);
    for (const v of violations) {
        console.error(`  - ${v.file}:${v.line} [${v.rule}]`);
        console.error(`    ${v.message}`);
        console.error(`    className: "${v.snippet}"\n`);
    }
    process.exit(1);
}

console.log(`✅ [UI Contrast Harness] ${files.length} ファイルを検査し、低コントラスト違反は 0 件でした。`);
