// Client half for @open-1c-ai/dsh-kit-manager: Workspace Cockpit v3.1 (3 tabs + Slide-over Drawer + CR Sandbox + ErrorBoundary + Light/Dark).
window.__ModuleLoader__.load({
  id: '@open-1c-ai/dsh-kit-manager',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useCallback, useRef } = React;

    const PANEL_ID = 'open-1c-kit-manager';
    const STYLE_ID = '@open-1c-ai/dsh-kit-manager/styles-v31';
    const TAB_EVENT = 'open-1c-kit:select-tab';
    const STATE_SYNC_EVENT = 'open-1c-kit:state-changed';

    const TABS = [
      { id: 'work', label: 'Рабочая зона' },
      { id: 'team', label: 'Команда и правила' },
      { id: 'env', label: 'Среда и обновления' },
    ];

    const NOTICE_LABELS = {
      'apply': 'Настройки применены и записаны в профиль DSH',
      'install-missing': 'Недостающие компоненты установлены',
      'mcp-setup': 'MCP-инструменты (uv) установлены',
      'bsl-setup': 'Анализатор BSL загружен',
      'rg-setup': 'ripgrep (rg.exe) загружен',
      'update': 'Комплект и зависимости обновлены',
      'workspace/save': 'Проект 1С сохранён',
      'workspace/delete': 'Проект 1С удалён',
      'workspace/active': 'Проект по умолчанию переключён',
      'workspace/discover-ext': 'Поиск расширений CFE выполнен',
      'onec-lite/reindex': 'Поисковый индекс перестроен',
      'schedule': 'Расписание автосинхронизации сохранено',
      'preset/import': 'Пресет команды применён безопасно',
      'onec-lite/detect': 'Автопоиск onec_lite выполнен',
      'stand/save': 'Стенд 1С сохранён',
      'stand/delete': 'Стенд 1С удалён',
      'stand/default': 'Основной стенд переключён',
      'onec-lite/platform-help': 'Справка платформы (.hbk) обновлена',
      'global-rules/save': 'Общие правила команды сохранены',
      'project-rules/save': 'Проектные правила сохранены и синхронизированы',
      'fts/prune': 'Устаревшие индексы удалены',
      'guards/save': 'Настройки защит 1С сохранены',
      'session-toggles': 'Сессионные настройки проверки BSL обновлены',
      'scope': 'Режим 1С-контекста обновлён',
      'cr/profile': 'Профиль Хранилища 1С (CR) обновлён',
      'cr/op': 'Операция Хранилища 1С выполнена',
      'conf-cfg': 'Настройка conf.cfg (DisableUnsafeActionProtection) обновлена',
    };

    const CR_ACTION_TOOLTIPS = {
      sync_and_apply: 'Полный фоновый цикл:\n1) 1cv8 DESIGNER обновляет Базу А из Хранилища (только чтение);\n2) экспорт XML из Базы А в Git-песочницу (ibcmd/1cv8);\n3) загрузка XML в Базу Б + обновление БД.\nДлительность: ~2–6 мин.\nРаботает в фоне; при диалоге входа 1cv8 автоматически остановится (~6 с).',
      sync_workspace: '1) Обновляет Базу А из Хранилища (только чтение через 1cv8 DESIGNER);\n2) Выгружает XML в Git-песочницу через ibcmd config export --sync (или 1cv8 DESIGNER, если ibcmd отключён/недоступен).\nБазу Б не трогает.\nДлительность: ~1–4 мин.',
      apply_dev: 'Загружает изменённый XML из песочницы в Базу Б (ibcmd/1cv8) и обновляет БД.\nБазу А и Хранилище не трогает.\nДлительность: ~10–90 с.',
      pull_from_dev: 'Обратная выгрузка XML из Базы Б (песочницы) в локальную XML-папку (ibcmd --sync или 1cv8 DESIGNER).\nИзменения остаются в Git working tree без автокоммита для анализа diff, проверок и последующего переноса в Базу А.\nДлительность: ~10–90 с.',
      check_locks: 'Фоновая проверка занятых объектов (только чтение): 1cv8 DESIGNER /ConfigurationRepositoryReport по Базе А и ХР для основной конфигурации и каждого расширения.\nБазы и ХР не изменяет.\nНа полной конфигурации занимает ~1–4 мин (основная конфигурация дольше всего, расширения быстрее).',
      probe_cr_auth: 'Быстрая параллельная проверка доступа ibcmd infobase config info для Базы А и Базы Б с учётными данными из env-переменных (только чтение).\nДлительность: ~1–5 с.',
      activate_ibcmd_auth: 'В фоне запускает настройку пользователя ibcmd на Базе А и Базе Б (таймаут 180 с на базу) с проверкой через probe_cr_auth.\nЕсли появится «Предупреждение безопасности» — нажмите «Да»; при окне входа сработает авто-стоп (~8 с).',
      prepare_cr_push: '3-сторонняя сверка (XML / База А / блокировки ХР) перед ручным захватом/помещением (только чтение).\nСама ничего не захватывает и не помещает в ХР.\nДлительность: ~10–60 с.',
      release_base_a: 'Сбрасывает мягкую блокировку Базы А внутри плагина после подтверждения.\nНичего не меняет в 1С и ХР — используйте только после ручного помещения изменений в ХР.\nДлительность: <1 с.',
    };

    const CR_QUICK_ACTIONS = [
      ['sync_and_apply', '🔄 А → XML → Б'],
      ['sync_workspace', '⬇ Обновить из ХР'],
      ['apply_dev', '⚡ Применить в Базу Б'],
      ['pull_from_dev', '⬆ Из Б → XML'],
      ['check_locks', '🔎 Блокировки'],
      ['probe_cr_auth', '🔌 Проверить ibcmd'],
      ['activate_ibcmd_auth', '🔑 Активировать ibcmd'],
      ['prepare_cr_push', '📤 Чек перед ХР'],
    ];

    const CR_BG_OPS = new Set([
      'sync_and_apply',
      'sync_workspace',
      'pull_from_dev',
      'check_locks',
      'activate_ibcmd_auth',
    ]);

    function formatCrRunBadge(run) {
      const ts = run?.finishedAt || run?.at;
      if (!ts) return '';
      const dt = new Date(ts);
      if (Number.isNaN(dt.getTime())) return '';
      const hhmm = dt.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
      const rawSec = run.durationSec !== undefined
        ? Number(run.durationSec)
        : (run.durationMs !== undefined ? Math.round(Number(run.durationMs) / 1000) : 0);
      const sec = Math.max(0, Number.isFinite(rawSec) ? rawSec : 0);
      const dur = sec >= 60 ? `${Math.floor(sec / 60)}м ${sec % 60}с` : `${sec}с`;
      return `${run.ok === false ? '⚠ ' : ''}${hhmm} · ${dur}`;
    }

    const CSS = `
      .okm {
        box-sizing: border-box;
        color: var(--dsw-alias-label-primary, #0f172a);
        font-size: 13px;
        line-height: 1.48;
        --okm-accent: #2563eb;
        --okm-accent-soft: rgba(37,99,235,0.10);
        --okm-ok: #059669;
        --okm-ok-soft: rgba(16,185,129,0.13);
        --okm-warn: #d97706;
        --okm-warn-soft: rgba(245,158,11,0.14);
        --okm-err: #dc2626;
        --okm-err-soft: rgba(220,38,38,0.12);
        --okm-page-bg: #f1f4f9;
        --okm-card-bg: #ffffff;
        --okm-card-border: rgba(15,23,42,0.13);
        --okm-card-shadow: 0 1px 2px rgba(15,23,42,0.05);
        --okm-sub-bg: #f8fafc;
        --okm-sub-border: rgba(15,23,42,0.11);
        --okm-input-bg: #ffffff;
        --okm-border-strong: rgba(15,23,42,0.20);
        --okm-muted: var(--dsw-alias-label-secondary, #475569);
      }
      @media (prefers-color-scheme: dark) {
        .okm {
          color: var(--dsw-alias-label-primary, #e6ebf2);
          --okm-accent: #60a5fa;
          --okm-accent-soft: rgba(96,165,250,0.18);
          --okm-ok: #34d399;
          --okm-ok-soft: rgba(52,211,153,0.16);
          --okm-warn: #fbbf24;
          --okm-warn-soft: rgba(251,191,36,0.16);
          --okm-err: #f87171;
          --okm-err-soft: rgba(248,113,113,0.16);
          --okm-page-bg: var(--dsw-alias-bg-layer-2, #12151a);
          --okm-card-bg: var(--dsw-alias-bg-base, #181c22);
          --okm-card-border: var(--dsw-alias-border-l1, rgba(255,255,255,0.10));
          --okm-card-shadow: none;
          --okm-sub-bg: var(--dsw-alias-bg-layer-1, #1e232b);
          --okm-sub-border: var(--dsw-alias-border-l1, rgba(255,255,255,0.10));
          --okm-input-bg: var(--dsw-alias-bg-layer-1, #1e232b);
          --okm-border-strong: var(--dsw-alias-border-l2, rgba(255,255,255,0.18));
          --okm-muted: var(--dsw-alias-label-secondary, #9aa4b2);
        }
      }
      body[data-ds-dark-theme] .okm, body.dark .okm, [data-theme="dark"] .okm, .dark .okm, [data-color-scheme="dark"] .okm {
        color: var(--dsw-alias-label-primary, #e6ebf2);
        --okm-accent: #60a5fa;
        --okm-accent-soft: rgba(96,165,250,0.18);
        --okm-ok: #34d399;
        --okm-ok-soft: rgba(52,211,153,0.16);
        --okm-warn: #fbbf24;
        --okm-warn-soft: rgba(251,191,36,0.16);
        --okm-err: #f87171;
        --okm-err-soft: rgba(248,113,113,0.16);
        --okm-page-bg: var(--dsw-alias-bg-layer-2, #12151a);
        --okm-card-bg: var(--dsw-alias-bg-base, #181c22);
        --okm-card-border: var(--dsw-alias-border-l1, rgba(255,255,255,0.10));
        --okm-card-shadow: none;
        --okm-sub-bg: var(--dsw-alias-bg-layer-1, #1e232b);
        --okm-sub-border: var(--dsw-alias-border-l1, rgba(255,255,255,0.10));
        --okm-input-bg: var(--dsw-alias-bg-layer-1, #1e232b);
        --okm-border-strong: var(--dsw-alias-border-l2, rgba(255,255,255,0.18));
        --okm-muted: var(--dsw-alias-label-secondary, #9aa4b2);
      }
      .okm input::placeholder, .okm textarea::placeholder { color: var(--okm-muted); opacity: 0.72; }
      .okm * { box-sizing: border-box; }
      .okm :focus-visible { outline: 2px solid var(--okm-accent); outline-offset: 2px; }
      .okm-page { height: 100%; overflow: auto; padding: 16px 22px 36px; background: var(--okm-page-bg); }
      .okm-wrap { max-width: 1240px; width: 100%; margin: 0 auto; display: flex; flex-direction: column; gap: 12px; }
      .okm-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
      .okm h1 { margin: 0; font-size: 20px; letter-spacing: -0.01em; }
      .okm h2 { margin: 0; font-size: 14.5px; }
      .okm h3 { margin: 0; font-size: 13px; }
      .okm .muted { color: var(--okm-muted); font-size: 12px; }
      .okm .mono { font-family: ui-monospace, Consolas, monospace; }
      .okm .trunc { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
      .okm .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
      .okm .between { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
      .okm .card { background: var(--okm-card-bg); border: 1px solid var(--okm-card-border); box-shadow: var(--okm-card-shadow); border-radius: 12px; padding: 13px 15px; width: 100%; }
      .okm .subcard { background: var(--okm-sub-bg); border: 1px solid var(--okm-sub-border); border-radius: 10px; padding: 10px 12px; }
      .okm .subcard.active { border-color: var(--okm-accent); background: var(--okm-accent-soft); }
      .okm .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }
      .okm .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
      .okm .tabs { display: inline-flex; align-self: flex-start; gap: 4px; padding: 4px; border-radius: 10px; background: var(--okm-card-bg); border: 1px solid var(--okm-card-border); box-shadow: var(--okm-card-shadow); flex-wrap: wrap; }
      .okm button { min-height: 30px; padding: 4px 11px; font: inherit; font-size: 12.5px; font-weight: 500; border: 1px solid var(--okm-border-strong); border-radius: 8px; background: var(--okm-sub-bg); color: inherit; cursor: pointer; }
      .okm button:hover:not(:disabled) { border-color: var(--okm-accent); }
      .okm button:disabled { opacity: 0.48; cursor: not-allowed; }
      .okm button.primary { background: linear-gradient(180deg, #3b82f6, #2563eb); border-color: #1d4ed8; color: #fff; font-weight: 600; }
      .okm button.danger { border-color: rgba(220,38,38,0.45); color: var(--okm-err); }
      .okm button.mini { min-height: 24px; padding: 2px 8px; font-size: 11.5px; border-radius: 6px; }
      .okm button.close-x { min-height: 22px; padding: 0 7px; font-size: 13px; border-color: transparent; background: transparent; }
      .okm button.link { min-height: 22px; padding: 0 4px; border-color: transparent; background: transparent; color: var(--okm-accent); font-size: 12px; }
      .okm .tabs button { border-color: transparent; background: transparent; border-radius: 7px; }
      .okm .tabs button.active { background: var(--okm-accent-soft); border-color: rgba(37,99,235,0.45); color: var(--okm-accent); font-weight: 600; }
      .okm .seg { display: inline-flex; gap: 4px; padding: 3px; border-radius: 9px; background: var(--okm-page-bg); border: 1px solid var(--okm-sub-border); }
      .okm .seg button { border-color: transparent; background: transparent; min-height: 26px; font-size: 12px; }
      .okm .seg button.active { background: var(--okm-accent-soft); border-color: rgba(37,99,235,0.45); color: var(--okm-accent); font-weight: 600; }
      .okm .mode-seg { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px; }
      .okm .mode-seg-btn { min-height: 24px; padding: 3px 6px; border-radius: 6px; border: 1px solid var(--okm-border-strong); background: var(--okm-sub-bg); font-size: 11.5px; text-align: center; white-space: nowrap; }
      .okm .mode-seg-btn.active { border-color: var(--okm-accent); background: var(--okm-accent-soft); color: var(--okm-accent); font-weight: 600; }
      .okm .mode-seg-btn.active.ok { border-color: rgba(16,185,129,0.55); background: var(--okm-ok-soft); color: var(--okm-ok); font-weight: 600; }
      .okm input:not([type="checkbox"]):not([type="radio"]), .okm select, .okm textarea { width: 100%; font: inherit; font-size: 12.5px; padding: 6px 9px; border: 1px solid var(--okm-border-strong); border-radius: 8px; background: var(--okm-input-bg); color: inherit; min-width: 0; }
      .okm input[type="checkbox"], .okm input[type="radio"] { width: auto; padding: 0; margin: 0; flex: 0 0 auto; accent-color: var(--okm-accent); }
      .okm label.field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--okm-muted); }
      .okm label.check { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer; }
      .okm .path-wrap { position: relative; display: flex; align-items: center; width: 100%; }
      .okm .path-wrap input { padding-right: 66px; text-overflow: ellipsis; }
      .okm .path-browse { position: absolute; right: 4px; top: 50%; transform: translateY(-50%); min-height: 22px !important; height: 22px; padding: 0 8px !important; font-size: 11px !important; border-radius: 5px !important; background: var(--okm-card-bg) !important; }
      .okm .badge { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 600; border: 1px solid var(--okm-sub-border); background: var(--okm-sub-bg); color: var(--okm-muted); }
      .okm .badge.ok { background: var(--okm-ok-soft); color: var(--okm-ok); border-color: rgba(16,185,129,0.38); }
      .okm .badge.warn { background: var(--okm-warn-soft); color: var(--okm-warn); border-color: rgba(245,158,11,0.4); }
      .okm .badge.err { background: var(--okm-err-soft); color: var(--okm-err); border-color: rgba(220,38,38,0.45); }
      .okm .badge.info { background: var(--okm-accent-soft); color: var(--okm-accent); border-color: rgba(37,99,235,0.4); }
      .okm .banner { display: flex; justify-content: space-between; align-items: center; gap: 10px; border-radius: 10px; padding: 8px 12px; font-size: 12.5px; border: 1px solid var(--okm-card-border); background: var(--okm-card-bg); }
      .okm .banner.warn { border-left: 4px solid var(--okm-warn); background: var(--okm-warn-soft); }
      .okm .banner.ok { border-color: rgba(16,185,129,0.45); background: var(--okm-ok-soft); }
      .okm .banner.err { border-color: rgba(220,38,38,0.45); background: var(--okm-err-soft); }
      .okm .sticky-dirty { position: sticky; top: 0; z-index: 25; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; padding: 8px 12px; border-radius: 10px; border: 1px solid rgba(245,158,11,0.55); background: var(--okm-card-bg); box-shadow: 0 4px 14px rgba(0,0,0,0.18); font-size: 12.5px; }
      .okm .role-card { border: 1px solid var(--okm-sub-border); border-radius: 10px; padding: 10px 12px; background: var(--okm-sub-bg); display: flex; flex-direction: column; gap: 6px; justify-content: space-between; cursor: pointer; }
      .okm .role-card.active { border-color: var(--okm-accent); box-shadow: inset 0 0 0 1px var(--okm-accent); background: var(--okm-accent-soft); }
      .okm .probe-box { margin-top: 6px; padding: 7px 10px; border-radius: 8px; font-size: 12px; border: 1px solid var(--okm-sub-border); background: var(--okm-sub-bg); display: flex; justify-content: space-between; align-items: center; gap: 8px; }
      .okm .probe-box.ok { border-color: rgba(16,185,129,0.45); background: var(--okm-ok-soft); color: var(--okm-ok); }
      .okm .probe-box.warn { border-color: rgba(245,158,11,0.45); background: var(--okm-warn-soft); color: var(--okm-warn); }
      .okm .probe-box.err { border-color: rgba(220,38,38,0.45); background: var(--okm-err-soft); color: var(--okm-err); }
      .okm .bar-track { width: 100%; height: 6px; border-radius: 999px; background: var(--okm-sub-border); overflow: hidden; }
      .okm .bar-fill { height: 100%; background: linear-gradient(90deg, #3b82f6, #2563eb); }
      .okm table { width: 100%; border-collapse: collapse; font-size: 12px; }
      .okm th, .okm td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--okm-sub-border); vertical-align: top; }
      .okm th { color: var(--okm-muted); font-weight: 600; font-size: 11.5px; }
      .okm details summary { cursor: pointer; font-weight: 600; font-size: 12.5px; }
      .okm .drawer-backdrop { position: fixed; inset: 0; z-index: 80; background: rgba(0,0,0,0.48); backdrop-filter: blur(2px); }
      .okm .drawer-panel { position: fixed; top: 0; right: 0; bottom: 0; z-index: 85; width: 100%; max-width: 580px; background: var(--okm-card-bg); border-left: 1px solid var(--okm-card-border); box-shadow: -8px 0 32px rgba(0,0,0,0.32); display: flex; flex-direction: column; }
      .okm .drawer-head { padding: 12px 16px; border-bottom: 1px solid var(--okm-sub-border); display: flex; justify-content: space-between; align-items: center; gap: 10px; }
      .okm .drawer-body { flex: 1; overflow-y: auto; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; }
      .okm .drawer-foot { padding: 12px 16px; border-top: 1px solid var(--okm-sub-border); display: flex; justify-content: flex-end; gap: 8px; }
      .okm .toast-box { position: fixed; top: 14px; left: 50%; transform: translateX(-50%); z-index: 120; display: flex; flex-direction: column; gap: 8px; max-width: 480px; width: max-content; }
      .okm .pop-menu { position: absolute; left: 0; top: 42px; z-index: 40; width: 340px; max-width: 92vw; max-height: 70vh; overflow-y: auto; padding: 10px; border-radius: 10px; background: var(--okm-card-bg); border: 1px solid var(--okm-border-strong); box-shadow: 0 10px 28px rgba(0,0,0,0.28); display: flex; flex-direction: column; gap: 6px; }
      .okm .pop-sep { height: 1px; background: var(--okm-sub-border); margin: 2px 0; }
      .okm .pop-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 11px; font-weight: 600; color: var(--okm-muted); }
      .okm .pop-item { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; text-align: left; min-height: 26px; padding: 3px 8px; font-size: 11.5px; border-color: transparent; background: transparent; border-radius: 6px; }
      .okm .pop-item:hover { background: var(--okm-accent-soft); border-color: transparent; color: var(--okm-accent); }
      .okm .pop-item.active { background: var(--okm-accent-soft); color: var(--okm-accent); font-weight: 600; }
    `;

    let pendingInitialTab = null;

    function notifyStateChanged() {
      if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
        try {
          window.dispatchEvent(new CustomEvent(STATE_SYNC_EVENT));
        } catch {
          // ignore
        }
      }
    }

    function ensureStyles() {
      if (typeof document === 'undefined' || document.getElementById(STYLE_ID)) return;
      const el = document.createElement('style');
      el.id = STYLE_ID;
      el.textContent = CSS;
      document.head.appendChild(el);
    }

    function baseUrl() {
      const origin = typeof window !== 'undefined' && window.location && window.location.origin;
      if (origin && /^https?:/i.test(origin)) return origin;
      const boot = (typeof window !== 'undefined' && window.__DSH_BOOT__) || {};
      const cand = boot.webUrl || boot.url || boot.origin || '';
      return typeof cand === 'string' && /^https?:/i.test(cand) ? cand : '';
    }

    function apiFetch(url, opts = {}) {
      return fetch(url, { credentials: 'same-origin', ...opts });
    }

    async function readJsonSafe(res) {
      if (res && typeof res.text === 'function') {
        const raw = await res.text();
        if (!raw || !raw.trim()) return { ok: Boolean(res.ok), error: res.ok ? '' : `HTTP ${res.status}` };
        try {
          return JSON.parse(raw);
        } catch {
          return { ok: false, error: raw.trim().slice(0, 300) || `HTTP ${res.status}` };
        }
      }
      if (res && typeof res.json === 'function') {
        return res.json();
      }
      return { ok: false, error: `HTTP ${res?.status || 0}` };
    }

    function translateErr(msg) {
      const s = String(msg || '');
      if (/fetch failed|ECONNREFUSED|ENOTFOUND|network/i.test(s)) {
        return `Не удалось подключиться (${s}). Проверьте URL и доступность сервиса.`;
      }
      return s;
    }

    function isProdTarget(text) {
      const s = String(text || '').toLowerCase();
      if (!s || /dev|test|copy|qa|stage|sandbox/.test(s)) return false;
      return /(?:^|[^a-zа-я0-9])(prod|prd|прод)(?:$|[^a-zа-я0-9])|[-_]1p\b/i.test(s);
    }

    function describeCrBase(kind, standId, filePath, server, ref, standsMap) {
      if (standId && standsMap && standsMap[standId]) {
        const st = standsMap[standId];
        if (st.file_path) return `${standId} (File="${st.file_path}")`;
        if (st.server || st.ref) return `${standId} (${st.server || '?'}/${st.ref || '?'})`;
        return standId;
      }
      if (kind === 'server' || ((server || ref) && !filePath)) {
        return server || ref ? `Srvr="${server || '?'}";Ref="${ref || '?'}"` : '—';
      }
      return filePath || '—';
    }

    const BaseReactComponent = (React && typeof React.Component === 'function')
      ? React.Component
      : class FallbackComponent {
        constructor(props) { this.props = props; }
        setState(updater) {
          this.state = {
            ...(this.state || {}),
            ...(typeof updater === 'function' ? updater(this.state || {}, this.props) : updater),
          };
        }
      };

    class KitErrorBoundary extends BaseReactComponent {
      constructor(props) {
        super(props);
        this.state = { error: null, resetTick: 0 };
        this._onExternalTab = (ev) => {
          if (this.state?.error) {
            if (ev?.detail) pendingInitialTab = ev.detail;
            this.setState((prev) => ({ error: null, resetTick: (prev?.resetTick || 0) + 1 }));
          }
        };
      }

      componentDidMount() {
        if (typeof window !== 'undefined' && !this.props?.compact && typeof window.addEventListener === 'function') {
          window.addEventListener(TAB_EVENT, this._onExternalTab);
        }
      }

      componentWillUnmount() {
        if (typeof window !== 'undefined' && !this.props?.compact && typeof window.removeEventListener === 'function') {
          window.removeEventListener(TAB_EVENT, this._onExternalTab);
        }
      }

      static getDerivedStateFromError(error) {
        return { error: error || new Error('Неизвестная ошибка отображения интерфейса') };
      }

      componentDidCatch(error, info) {
        try {
          if (typeof console !== 'undefined' && console.error) {
            console.error('[open-1c-ai/dsh-kit-manager] UI render error:', error, info?.componentStack || '');
          }
        } catch {
          // ignore console errors
        }
      }

      render() {
        if (this.state?.error) {
          const errText = String(this.state.error?.message || this.state.error || 'Неизвестная ошибка');
          if (this.props?.compact) {
            return h(
              'div',
              {
                className: 'okm',
                'data-testid': 'okm-error-boundary-compact',
                style: { fontSize: 11.5, color: 'var(--okm-err, #dc2626)', padding: '3px 8px' },
              },
              `⚠ Ошибка виджета 1C AI Kit: ${errText}`,
            );
          }
          return h(
            'div',
            { className: 'okm okm-page', 'data-testid': 'okm-error-boundary' },
            h(
              'div',
              { className: 'okm-wrap' },
              h(
                'div',
                { className: 'card', style: { borderLeft: '4px solid var(--okm-err, #dc2626)', display: 'flex', flexDirection: 'column', gap: 10 } },
                h('h2', null, '⚠ Ошибка отображения вкладки «1C AI Kit»'),
                h('p', { className: 'muted', style: { margin: 0 } }, 'Произошла ошибка при отрисовке интерфейса, но DeepSeek Harness продолжает работать. Можно вернуться на стартовую вкладку без перезапуска.'),
                h('pre', { className: 'mono', style: { padding: 10, borderRadius: 8, background: 'var(--okm-sub-bg)', overflow: 'auto', margin: 0, whiteSpace: 'pre-wrap' } }, errText),
                h(
                  'div',
                  { className: 'row' },
                  h('button', {
                    type: 'button',
                    className: 'primary',
                    onClick: () => {
                      pendingInitialTab = 'work';
                      this.setState((prev) => ({ error: null, resetTick: (prev?.resetTick || 0) + 1 }));
                    },
                  }, '↩ Вернуться на «Рабочую зону»'),
                  h('button', {
                    type: 'button',
                    onClick: () => this.setState((prev) => ({ error: null, resetTick: (prev?.resetTick || 0) + 1 })),
                  }, '↻ Повторить'),
                ),
              ),
            ),
          );
        }
        const Comp = this.props?.Component;
        if (Comp) {
          return h(Comp, { ...(this.props.componentProps || {}), key: this.state?.resetTick || 0 });
        }
        return this.props?.children || null;
      }
    }

    function Icon(props) {
      const size = (props && props.size) || 20;
      return h(
        'svg',
        { viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor', strokeWidth: 1.8 },
        h('rect', { x: 3, y: 3, width: 18, height: 18, rx: 3 }),
        h('path', { d: 'M8 9h8M8 13h5M8 17h3' }),
        h('circle', { cx: 16.5, cy: 15.5, r: 2.2 }),
      );
    }

    function Badge({ ok, warn, err, info, neutral, label, title, onClick, testId }) {
      const cls = ok ? 'badge ok' : err ? 'badge err' : info ? 'badge info' : neutral ? 'badge' : warn ? 'badge warn' : 'badge';
      if (onClick) {
        return h('button', { type: 'button', className: cls, title, onClick, 'data-testid': testId, style: { minHeight: 22 } }, `${ok ? '✓' : '•'} ${label}`);
      }
      return h('span', { className: cls, title, 'data-testid': testId }, `${ok ? '✓' : '•'} ${label}`);
    }

    function PathInput({ label, value, onChange, placeholder, onBrowse, actionLabel, onAction }) {
      return h(
        'label',
        { className: 'field' },
        label && h(
          'div',
          { className: 'between' },
          h('span', null, label),
          actionLabel && onAction && h('button', { type: 'button', className: 'link', onClick: onAction }, actionLabel),
        ),
        h(
          'div',
          { className: 'path-wrap' },
          h('input', { value: value || '', placeholder: placeholder || '', onChange: (e) => onChange(e.target.value) }),
          onBrowse && h('button', { type: 'button', className: 'path-browse', onClick: onBrowse }, 'Обзор'),
        ),
      );
    }

    function KitManagerPage() {
      ensureStyles();
      const fileInputRef = useRef(null);
      const pageRef = useRef(null);
      const [activeTab, setActiveTab] = useState(() => {
        const init = pendingInitialTab || 'work';
        pendingInitialTab = null;
        return init;
      });
      const [guards, setGuards] = useState({
        bomCrlf: true,
        searchGuard: true,
        postCompactRestore: true,
        toolLoopGuard: true,
        supportGuard: true,
        dynamicRules: true,
        rejectInvalidBsl: false,
        piiFilterEnabled: false,
        crRepoEnabled: false,
      });
      const [sessionToggles, setSessionToggles] = useState({
        rustBslEnabled: true,
        externalLintEnabled: true,
      });
      const [scopeMode, setScopeMode] = useState('auto');
      const [confCfgRegex, setConfCfgRegex] = useState('');
      const [crBgJob, setCrBgJob] = useState(null);
      const [confirmDeleteCrId, setConfirmDeleteCrId] = useState('');

      const [viewScope, setViewScope] = useState('');
      const [projMenuOpen, setProjMenuOpen] = useState(false);
      const [projSearch, setProjSearch] = useState('');
      const [openStandMenuId, setOpenStandMenuId] = useState('');
      const [confirmDeleteStandId, setConfirmDeleteStandId] = useState('');
      const [confirmDeleteProj, setConfirmDeleteProj] = useState('');
      const [envHelpStandId, setEnvHelpStandId] = useState('');

      const [status, setStatus] = useState(null);
      const [opStatus, setOpStatus] = useState(null);
      const [dismissedOpId, setDismissedOpId] = useState('');
      const [loading, setLoading] = useState(false);
      const [dirtyReasons, setDirtyReasons] = useState([]);
      const [restartNeeded, setRestartNeeded] = useState(false);
      const [diagExpanded, setDiagExpanded] = useState(false);

      // Persistent notice + error toast
      const [notice, setNotice] = useState('');
      const [noticeErr, setNoticeErr] = useState(false);

      // Zone B: DSH profile settings
      const [installBaseDir, setInstallBaseDir] = useState('');
      const [onecLitePath, setOnecLitePath] = useState('');
      const [projectRoot, setProjectRoot] = useState('.');
      const [oneCLiteMode, setOneCLiteMode] = useState('local_stdio');
      const [oneCLiteUrl, setOneCLiteUrl] = useState('');
      const [oneCLiteTokenEnv, setOneCLiteTokenEnv] = useState('');
      const [oneCLiteFtsDir, setOneCLiteFtsDir] = useState('');
      const [rgPath, setRgPath] = useState('');
      const [bslEngine, setBslEngine] = useState('auto');
      const [bslExe, setBslExe] = useState('');
      const [bslHeapMb, setBslHeapMb] = useState(0);
      const [selectedRoles, setSelectedRoles] = useState(['developer']);

      // Zone A: Global rules & Scheduler
      const [globalStandards, setGlobalStandards] = useState('');
      const [globalSourceDir, setGlobalSourceDir] = useState('');
      const [globalRepoUrl, setGlobalRepoUrl] = useState('');
      const [globalBranch, setGlobalBranch] = useState('main');
      const [globalRulesDirty, setGlobalRulesDirty] = useState(false);
      const [globalSyncInfo, setGlobalSyncInfo] = useState(null);

      const [schedMinutes, setSchedMinutes] = useState(0);
      const [schedPullProjects, setSchedPullProjects] = useState(false);
      const [schedReindex, setSchedReindex] = useState(false);
      const [schedPullRules, setSchedPullRules] = useState(false);
      const [schedPullRepos, setSchedPullRepos] = useState(false);
      const [schedDirty, setSchedDirty] = useState(false);

      // Probes & Presets
      const [liteDetected, setLiteDetected] = useState(null);
      const [remoteProbe, setRemoteProbe] = useState(null);
      const [bslProbe, setBslProbe] = useState(null);
      const [standProbes, setStandProbes] = useState({});
      const [presetText, setPresetText] = useState('');
      const [presetReport, setPresetReport] = useState('');

      // Slide-over Drawer
      const [drawer, setDrawer] = useState(null); // { kind, payload }
      const [drawerDraft, setDrawerDraft] = useState({});
      const [drawerDirty, setDrawerDirty] = useState(false);
      const [drawerCloseWarn, setDrawerCloseWarn] = useState(false);
      const [drawerProbe, setDrawerProbe] = useState(null);
      const [ibasesData, setIbasesData] = useState([]);
      const [ibasesSelected, setIbasesSelected] = useState({});
      const [agentPreview, setAgentPreview] = useState(null);

      const markDshDirty = (reason) => {
        setDirtyReasons((prev) => (prev.includes(reason) ? prev : [...prev, reason]));
      };

      const showNotice = (msg, isErr = false) => {
        setNoticeErr(Boolean(isErr));
        setNotice(msg);
      };

      const syncFormFromStatus = useCallback((data, isInitial = false) => {
        if (!data) return;
        if (data.sessionToggles && typeof data.sessionToggles === 'object') {
          setSessionToggles({
            rustBslEnabled: data.sessionToggles.rustBslEnabled !== false,
            externalLintEnabled: data.sessionToggles.externalLintEnabled !== false,
          });
        }
        if (data.scope && typeof data.scope === 'object' && data.scope.onecContextMode) {
          setScopeMode(String(data.scope.onecContextMode));
        }
        if (data.unsafeActionProtection && typeof data.unsafeActionProtection === 'object') {
          setConfCfgRegex((prev) => (isInitial ? (data.unsafeActionProtection.activeRegex || '') : prev));
        }
        const activeJobs = Array.isArray(data.cr?.activeJobs) ? data.cr.activeJobs : [];
        const runningJob = activeJobs.find((j) => j && j.inProgress);
        if (runningJob) {
          setCrBgJob((prev) => (prev && prev.jobId === runningJob.jobId ? { ...prev, ...runningJob } : runningJob));
        }
        if (!isInitial) return;

        const ui = data.uiState || {};
        setInstallBaseDir(ui.installBaseDir || data.installBaseDir || '');
        setOnecLitePath(ui.onecLitePath || '');
        setProjectRoot(ui.projectRoot || '.');
        if (Array.isArray(ui.roles) && ui.roles.length) setSelectedRoles(ui.roles);
        setOneCLiteMode(ui.oneCLiteMode === 'shared_http' ? 'shared_http' : 'local_stdio');
        setOneCLiteUrl(ui.oneCLiteUrl || '');
        setOneCLiteTokenEnv(ui.oneCLiteTokenEnv || '');
        setBslEngine(ui.bslEngine || data.bslEngine || 'auto');
        setBslExe(ui.bslExe || '');
        setBslHeapMb(Number(ui.bslHeapMb || 0));
        if (data.guards && typeof data.guards === 'object') {
          setGuards((prev) => ({ ...prev, ...data.guards }));
        } else if (ui.guards && typeof ui.guards === 'object') {
          setGuards((prev) => ({ ...prev, ...ui.guards }));
        }

        const lite = data.liteState || {};
        setOneCLiteFtsDir(lite.fts_dir || '');
        setRgPath(lite.rg_path || ui.rgPath || '');

        const gr = data.globalRules || ui.globalRules || {};
        setGlobalStandards(gr.standards || '');
        setGlobalSourceDir(gr.localDir || '');
        setGlobalRepoUrl(gr.repoUrl || '');
        setGlobalBranch(gr.branch || 'main');
        setGlobalRulesDirty(false);

        const sch = data.schedule || ui.schedule;
        if (sch) {
          setSchedMinutes(Number(sch.intervalMinutes || 0));
          setSchedPullProjects(Boolean(sch.autoPullProjects));
          setSchedPullRepos(Boolean(sch.autoPullRepos));
          setSchedPullRules(Boolean(sch.autoPullProjectRules));
          setSchedReindex(Boolean(sch.autoReindexOnecLite));
        }
        setSchedDirty(false);
        setDirtyReasons([]);

        const wsKeys = Object.keys(lite.workspaces || {});
        setViewScope((prev) => {
          if (prev && (prev === '__unlinked__' || prev === '__all__' || wsKeys.includes(prev))) return prev;
          return lite.active && wsKeys.includes(lite.active) ? lite.active : (wsKeys[0] || '__all__');
        });
      }, []);

      const fetchStatus = useCallback(async (checkUpdates = false, syncForms = false) => {
        setLoading(true);
        try {
          const url = `${baseUrl()}/open-1c-kit/status${checkUpdates ? '?checkUpdates=1' : ''}`;
          const res = await apiFetch(url);
          const data = await readJsonSafe(res);
          if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status || 0}`);
          setStatus(data);
          syncFormFromStatus(data, syncForms);
        } catch (err) {
          showNotice(`Ошибка статуса: ${translateErr(err.message || err)}`, true);
        } finally {
          setLoading(false);
        }
      }, [syncFormFromStatus]);

      useEffect(() => {
        void fetchStatus(false, true);
      }, [fetchStatus]);

      // Restore active CR background job on mount via GET /open-1c-kit/cr/jobs
      useEffect(() => {
        let cancelled = false;
        apiFetch(`${baseUrl()}/open-1c-kit/cr/jobs`)
          .then((r) => (r.ok ? readJsonSafe(r) : null))
          .then((data) => {
            if (cancelled || !data?.ok || !Array.isArray(data.jobs)) return;
            const active = data.jobs.find((j) => j && j.inProgress);
            if (active) setCrBgJob(active);
          })
          .catch(() => {});
        return () => { cancelled = true; };
      }, []);

      // External tab switcher & cross-slot state sync listeners
      useEffect(() => {
        if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') return undefined;
        const onTab = (ev) => {
          const next = String(ev?.detail || '');
          if (next && TABS.some((t) => t.id === next)) setActiveTab(next);
        };
        const onSync = () => {
          if (typeof document !== 'undefined' && document.hidden) return;
          void fetchStatus(false, false);
        };
        window.addEventListener(TAB_EVENT, onTab);
        window.addEventListener(STATE_SYNC_EVENT, onSync);
        return () => {
          window.removeEventListener(TAB_EVENT, onTab);
          window.removeEventListener(STATE_SYNC_EVENT, onSync);
        };
      }, [fetchStatus]);

      useEffect(() => {
        if (!notice || noticeErr) return undefined;
        const t = setTimeout(() => setNotice(''), 4500);
        return () => clearTimeout(t);
      }, [notice, noticeErr]);

      useEffect(() => {
        if (pageRef.current) pageRef.current.scrollTop = 0;
      }, [activeTab]);

      // P0 Hidden-tab aware poller for /open-1c-kit/op-status
      useEffect(() => {
        if (!loading && opStatus?.status !== 'running') return undefined;
        let cancelled = false;
        const poll = async (force = false) => {
          if (cancelled) return;
          if (!force && typeof document !== 'undefined' && document.hidden) return;
          try {
            const res = await apiFetch(`${baseUrl()}/open-1c-kit/op-status`);
            if (!res.ok || cancelled) return;
            const data = await readJsonSafe(res);
            if (!cancelled && data?.op) setOpStatus(data.op);
          } catch {
            // ignore transient polling error
          }
        };
        const onVisibility = () => {
          if (typeof document !== 'undefined' && !document.hidden) void poll(true);
        };
        void poll(false);
        const timer = setInterval(() => { void poll(false); }, 700);
        if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
          document.addEventListener('visibilitychange', onVisibility);
        }
        return () => {
          cancelled = true;
          clearInterval(timer);
          if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
            document.removeEventListener('visibilitychange', onVisibility);
          }
        };
      }, [loading, opStatus?.status]);

      // P0 Hidden-tab aware poller for CR background jobs (/open-1c-kit/cr/jobs)
      useEffect(() => {
        if (!crBgJob?.inProgress) return undefined;
        let cancelled = false;
        const trackedId = crBgJob.jobId;
        const pollJobs = async (force = false) => {
          if (cancelled) return;
          if (!force && typeof document !== 'undefined' && document.hidden) return;
          try {
            const res = await apiFetch(`${baseUrl()}/open-1c-kit/cr/jobs`);
            if (!res.ok || cancelled) return;
            const data = await readJsonSafe(res);
            if (cancelled || !data?.ok || !Array.isArray(data.jobs)) return;
            const found = data.jobs.find((j) => j && j.jobId === trackedId)
              || data.jobs.find((j) => j && j.inProgress);
            if (found) {
              setCrBgJob(found);
              if (!found.inProgress) {
                void fetchStatus(false, false);
              }
            }
          } catch {
            // ignore transient error
          }
        };
        const onVisibility = () => {
          if (typeof document !== 'undefined' && !document.hidden) void pollJobs(true);
        };
        const timer = setInterval(() => { void pollJobs(false); }, 2500);
        if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
          document.addEventListener('visibilitychange', onVisibility);
        }
        return () => {
          cancelled = true;
          clearInterval(timer);
          if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
            document.removeEventListener('visibilitychange', onVisibility);
          }
        };
      }, [crBgJob?.inProgress, crBgJob?.jobId, fetchStatus]);

      async function callPost(path, body = {}, { refresh = true, clearDirty = false, silentNotice = false, syncForms = false } = {}) {
        setLoading(true);
        if (!silentNotice) {
          setNotice('');
          setNoticeErr(false);
        }
        const routeKey = path.replace(/^\/open-1c-kit\//, '');
        const opKey = path.split('/').pop();
        try {
          const res = await apiFetch(`${baseUrl()}${path}`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(body),
          });
          const data = await readJsonSafe(res);
          try {
            const opRes = await apiFetch(`${baseUrl()}/open-1c-kit/op-status`);
            if (opRes.ok) {
              const opData = await readJsonSafe(opRes);
              if (opData?.op) setOpStatus(opData.op);
            }
          } catch {
            // ignore
          }
          if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
          if (data.restartRecommended) setRestartNeeded(true);
          if (clearDirty) setDirtyReasons([]);
          if (data.sessionToggles) {
            setSessionToggles({
              rustBslEnabled: data.sessionToggles.rustBslEnabled !== false,
              externalLintEnabled: data.sessionToggles.externalLintEnabled !== false,
            });
          }
          if (data.scope?.onecContextMode) setScopeMode(String(data.scope.onecContextMode));
          if (data.liteState || data.fts || data.stands || data.cr || data.scope || data.sessionToggles || data.unsafeActionProtection) {
            setStatus((prev) => (prev ? {
              ...prev,
              ...(data.liteState ? { liteState: data.liteState } : {}),
              ...(data.fts ? { fts: data.fts } : {}),
              ...(data.stands ? { stands: data.stands } : {}),
              ...(data.orphanIndexes ? { orphanIndexes: data.orphanIndexes } : {}),
              ...(data.cr ? { cr: data.cr } : {}),
              ...(data.scope ? { scope: data.scope } : {}),
              ...(data.sessionToggles ? { sessionToggles: data.sessionToggles } : {}),
              ...(data.unsafeActionProtection ? { unsafeActionProtection: data.unsafeActionProtection } : {}),
            } : prev));
          }
          if (refresh) await fetchStatus(false, syncForms);
          notifyStateChanged();
          if (!silentNotice) showNotice(NOTICE_LABELS[routeKey] || NOTICE_LABELS[opKey] || `Выполнено: ${opKey}`, false);
          return data;
        } catch (err) {
          const errMsg = translateErr(err.message || err);
          if (!silentNotice) showNotice(`Ошибка: ${errMsg}`, true);
          return { ok: false, error: errMsg };
        } finally {
          setLoading(false);
        }
      }

      async function pickFolder(title, initialPath, onPicked) {
        const res = await callPost('/open-1c-kit/pick-path', { title, initialPath }, { refresh: false, silentNotice: true });
        if (res && !res.cancelled && res.path) onPicked(res.path);
      }

      const tools = status?.doctor?.tools || {};
      const repos = status?.doctor?.repositories || {};
      const rolesMap = status?.roles || {};
      const dshInfo = status?.doctor?.clients?.dsh || {};
      const liteState = status?.liteState || { workspaces: {}, active: '' };
      const ftsInfo = status?.fts || { ftsDir: '', workspaces: {} };
      const platforms = [...(status?.platforms || [])];
      const disk = status?.disk || null;
      const orphanIndexes = status?.orphanIndexes || ftsInfo?.orphans || { count: 0, sizeMb: 0 };
      const standsMap = status?.stands?.stands || {};
      const defaultStandId = status?.stands?.default || '';
      const standEnvStatus = status?.standEnvStatus || {};
      const tokenStatus = status?.oneCLiteTokenStatus || { envName: oneCLiteTokenEnv, isSet: true };
      const wsEntries = Object.entries(liteState.workspaces || {});
      const wsNamesSet = new Set(wsEntries.map(([n]) => n));
      const unlinkedStands = Object.entries(standsMap).filter(([, st]) => !st.workspace || !wsNamesSet.has(st.workspace));

      const crData = status?.cr || { profiles: [], activeProfileId: '', lastRuns: {}, activeJobs: [] };
      const crProfiles = Array.isArray(crData.profiles) ? crData.profiles : [];
      const activeCrId = String(crData.activeProfileId || crProfiles[0]?.id || '').trim();
      const activeCrProfile = crProfiles.find((p) => p && p.id === activeCrId) || crProfiles[0] || null;
      const crLastRuns = crData.lastRuns || {};
      const dynamicRulesCatalog = status?.dynamicRulesCatalog || null;
      const unsafeProt = status?.unsafeActionProtection || null;
      const pluginVersion = status?.pluginVersion || '0.5.2';

      const mcpInstalled = Boolean(tools['onec-lite']?.ok && tools['onec-bsl-mcp']?.ok);
      const bslInfo = status?.connected?.bslServer || {};
      const bslInstalled = Boolean(bslInfo.installed);
      const rgInstalled = Boolean(tools.rg?.ok);
      const missingComponents = !mcpInstalled || !bslInstalled || !rgInstalled;
      const mcpReadyServers = (status?.connected?.mcpServers || []).filter((s) => s.name !== 'onec_stand' && s.status === 'ready').length;
      const hasStands = Object.keys(standsMap).length > 0;
      const standReady = (status?.connected?.mcpServers || []).some((s) => s.name === 'onec_stand' && s.status === 'ready');
      const mcpAllOk = mcpReadyServers >= 2 && (!hasStands || standReady) && Boolean(dshInfo.profilePatched);
      const mcpBadgeText = hasStands ? `MCP ${mcpReadyServers + (standReady ? 1 : 0)}/3` : `MCP ${mcpReadyServers}/2`;
      const diskPct = disk && disk.totalGb > 0 ? Math.min(100, Math.round(((disk.totalGb - disk.freeGb) / disk.totalGb) * 100)) : 0;

      const savedRoles = Array.isArray(status?.uiState?.roles) && status.uiState.roles.length ? status.uiState.roles : selectedRoles;
      const roleTitles = savedRoles.map((id) => rolesMap[id]?.title || id).join(', ');
      const rustBslSessionOn = sessionToggles.rustBslEnabled !== false;

      async function handleApply() {
        if (oneCLiteMode === 'shared_http' && oneCLiteTokenEnv.trim() && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(oneCLiteTokenEnv.trim())) {
          showNotice('Укажите только имя env-переменной (например ONEC_LITE_TOKEN), а не сам секрет.', true);
          return;
        }
        await callPost('/open-1c-kit/apply', {
          installBaseDir,
          onecLitePath,
          rgPath,
          projectRoot,
          oneCLiteMode,
          oneCLiteUrl,
          oneCLiteTokenEnv,
          oneCLiteFtsDir,
          bslEngine,
          bslExe,
          bslHeapMb: Number(bslHeapMb || 0),
          roles: selectedRoles,
          applyDshPatch: true,
          globalSkills: true,
        }, { clearDirty: true });
      }

      async function handleToggleSessionRustBsl(checked) {
        setSessionToggles((prev) => ({ ...prev, rustBslEnabled: checked }));
        const res = await callPost('/open-1c-kit/session-toggles', { rustBslEnabled: checked }, { refresh: false, silentNotice: true });
        if (res?.ok) {
          showNotice(
            checked
              ? 'Проверка BSL включена в текущей сессии.'
              : 'Проверка BSL отключена только до перезапуска DSH.',
            false,
          );
        } else {
          setSessionToggles((prev) => ({ ...prev, rustBslEnabled: !checked }));
        }
      }

      async function handleScopeModeChange(nextMode) {
        setScopeMode(nextMode);
        await callPost('/open-1c-kit/scope', { onecContextMode: nextMode }, { refresh: false });
      }

      async function handleRunCrOp(op, label, profileId, slotId = '') {
        if (loading) return;
        const isBg = CR_BG_OPS.has(op);
        const res = await callPost('/open-1c-kit/cr/op', {
          operation: op,
          profileId,
          ...(slotId ? { slotId } : {}),
          ...(isBg ? { background: true } : { syncWaitSec: 5 }),
        }, { refresh: false, silentNotice: true });
        if (res?.inProgress) {
          setCrBgJob(res);
          showNotice(res.summary || `Задача «${label}» запущена в фоне (${res.jobId || 'job'}).`, false);
        } else if (res?.ok) {
          if (res.jobId) setCrBgJob(res);
          if (res.crLastRuns) {
            setStatus((prev) => (prev ? { ...prev, cr: { ...(prev.cr || {}), lastRuns: res.crLastRuns } } : prev));
          } else {
            void fetchStatus(false, false);
          }
          showNotice(`${label}: выполнено${res.summary ? ` — ${res.summary}` : ''}`, false);
        } else {
          if (res?.jobId) setCrBgJob(res);
          showNotice(res?.error || `Ошибка операции ${op}`, true);
        }
      }

      function openDrawer(kind, payload = null) {
        setDrawer({ kind, payload });
        setDrawerDirty(false);
        setDrawerCloseWarn(false);
        setDrawerProbe(null);
        if (kind === 'project') {
          const ws = payload ? liteState.workspaces?.[payload] : null;
          const wsMeta = payload ? status?.workspaceMeta?.[payload] : null;
          setDrawerDraft({
            name: payload || '',
            root: ws?.root || '',
            projectRoot: wsMeta?.projectRoot || '',
            extRoots: (ws?.ext_roots || []).join('\n'),
            bspRoots: (ws?.bsp_roots || []).join('\n'),
            repo: ws?.repo || '',
            branch: ws?.branch || 'main',
            updateOnStart: ws?.update_on_start || 'off',
          });
        } else if (kind === 'stand') {
          const st = payload ? standsMap[payload] : null;
          const k = st ? (st.kind || (st.file_path ? 'file' : st.server ? 'server' : 'http')) : 'file';
          setDrawerDraft({
            id: payload || '',
            kind: k,
            filePath: st?.file_path || '',
            server: st?.server || '',
            ref: st?.ref || '',
            platform: st?.platform || '',
            url: st?.url || '',
            role: st?.role || 'dev',
            workspace: st?.workspace || (viewScope && !viewScope.startsWith('__') ? viewScope : ''),
            authMode: st?.auth_mode === 'windows' ? 'windows' : 'user',
            user: st?.user || '',
            passwordEnv: st?.password_env || '',
            allowWrite: Boolean(st?.allow_write),
          });
        } else if (kind === 'cr-profile') {
          const prof = payload ? crProfiles.find((p) => p && p.id === payload) : null;
          const rawBindings = Array.isArray(prof?.bindings) ? prof.bindings : [];
          const cfeBindings = rawBindings.filter((b) => b && String(b.kind || '').toLowerCase() === 'cfe');
          setDrawerDraft({
            id: prof?.id || '',
            name: prof?.name || '',
            repoHost: prof?.repoHost || '',
            repoPort: Number(prof?.repoPort || 1542),
            repoName: prof?.repoName || '',
            repoUser: prof?.repoUser || '',
            repoPasswordEnv: prof?.repoPasswordEnv || 'ONEC_CR_REPO_PASSWORD',
            lockPolicy: prof?.lockPolicy || 'early',
            workspaceDir: prof?.workspaceDir || '',
            standId: prof?.standId || '',
            ibFilePath: prof?.ibFilePath || '',
            ibServer: prof?.ibServer || '',
            ibRef: prof?.ibRef || '',
            ibAuthMode: prof?.ibAuthMode || 'none',
            ibUser: prof?.ibUser || '',
            ibPasswordEnv: prof?.ibPasswordEnv || '',
            devBaseKind: prof?.devBaseKind || ((prof?.devBaseServer || prof?.devBaseRef) ? 'server' : 'file'),
            devBaseStandId: prof?.devBaseStandId || '',
            devBasePath: prof?.devBasePath || '',
            devBaseServer: prof?.devBaseServer || '',
            devBaseRef: prof?.devBaseRef || '',
            devBaseAuthMode: prof?.devBaseAuthMode || 'none',
            devBaseUser: prof?.devBaseUser || '',
            devBasePasswordEnv: prof?.devBasePasswordEnv || '',
            cfeBindings: cfeBindings.map((b) => ({
              id: b.id || '',
              extensionName: b.extensionName || '',
              repoName: b.repoName || '',
              subdir: b.subdir || '',
              enabled: b.enabled !== false,
            })),
            slots: Array.isArray(prof?.slots)
              ? prof.slots.map((s) => ({
                id: s.id || '',
                name: s.name || '',
                branch: s.branch || '',
                worktreeDir: s.worktreeDir || '',
                ibPath: s.ibPath || s.devBasePath || '',
              }))
              : [],
          });
        } else if (kind === 'project-rules') {
          const isFallback = payload === '__fallback__';
          const pr = isFallback ? (status?.projectRules || {}) : (status?.projectRulesByWorkspace?.[payload] || {});
          const wsMeta = !isFallback ? status?.workspaceMeta?.[payload] : null;
          setDrawerDraft({
            workspace: isFallback ? '' : payload,
            projectRoot: pr.projectRoot || wsMeta?.projectRoot || projectRoot || '',
            devPrefix: pr.devPrefix || '',
            configVersion: pr.configVersion || '',
            bspVersion: pr.bspVersion || '',
            cfeOnly: pr.cfeOnly !== undefined ? Boolean(pr.cfeOnly) : true,
            sourceDir: pr.sourceDir || '',
            repoUrl: pr.repoUrl || '',
            branch: pr.branch || 'main',
            notes: pr.notes || '',
          });
        } else if (kind === 'ibases') {
          void callPost('/open-1c-kit/ibases/scan', {}, { refresh: false, silentNotice: true }).then((res) => {
            const list = res?.items || [];
            setIbasesData(list);
            const sel = {};
            list.forEach((b) => { if (!b.isProd) sel[b.id] = true; });
            setIbasesSelected(sel);
          });
        } else if (kind === 'agent-preview') {
          const wsArg = payload && payload !== '__fallback__' ? `?workspace=${encodeURIComponent(payload)}` : '';
          void apiFetch(`${baseUrl()}/open-1c-kit/agent-preview${wsArg}`)
            .then((r) => readJsonSafe(r))
            .then((d) => setAgentPreview(d))
            .catch(() => setAgentPreview(null));
        }
      }

      function requestCloseDrawer() {
        if (drawerDirty) {
          setDrawerCloseWarn(true);
          return;
        }
        setDrawer(null);
      }

      function forceCloseDrawer() {
        setDrawerDirty(false);
        setDrawerCloseWarn(false);
        setDrawer(null);
      }

      function copyToClipboard(txt, label) {
        if (typeof navigator !== 'undefined' && navigator?.clipboard?.writeText) {
          void navigator.clipboard.writeText(txt);
        }
        showNotice(`Скопировано: ${label}`, false);
      }

      function renderCfeChips(extRoots) {
        if (!Array.isArray(extRoots) || extRoots.length === 0) {
          return h('span', { className: 'muted' }, 'нет');
        }
        const names = extRoots.map((p) => String(p).split(/[\\/]/).filter(Boolean).pop() || p);
        return h(
          'div',
          { className: 'row', style: { gap: 4 } },
          names.slice(0, 2).map((n, i) => h('span', { key: `${n}-${i}`, className: 'badge mono', title: extRoots[i] }, n)),
          names.length > 2 && h('span', { className: 'badge', title: extRoots.slice(2).join('\n') }, `+${names.length - 2}`),
        );
      }

      function renderCrCard() {
        const showCr = Boolean(guards.crRepoEnabled || crProfiles.length > 0);
        if (!showCr) return null;

        const slotsList = Array.isArray(activeCrProfile?.slots) ? activeCrProfile.slots : [];
        const bindingsList = Array.isArray(activeCrProfile?.bindings) ? activeCrProfile.bindings : [];
        const cfeList = bindingsList.filter((b) => b && String(b.kind || '').toLowerCase() === 'cfe');
        const activeRuns = (activeCrProfile?.id && crLastRuns[activeCrProfile.id]) || {};

        const baseALabel = activeCrProfile
          ? describeCrBase(
            (activeCrProfile.ibServer || activeCrProfile.ibRef) && !activeCrProfile.ibFilePath ? 'server' : 'file',
            activeCrProfile.standId,
            activeCrProfile.ibFilePath,
            activeCrProfile.ibServer,
            activeCrProfile.ibRef,
            standsMap,
          )
          : '—';
        const baseBLabel = activeCrProfile
          ? describeCrBase(
            activeCrProfile.devBaseKind || 'file',
            activeCrProfile.devBaseStandId,
            activeCrProfile.devBasePath,
            activeCrProfile.devBaseServer,
            activeCrProfile.devBaseRef,
            standsMap,
          )
          : '—';

        const serverNoneWarnBases = (() => {
          if (!activeCrProfile) return [];
          if (activeRuns.probe_cr_auth?.ok === true) return [];
          const stA = activeCrProfile.standId ? standsMap[activeCrProfile.standId] : null;
          const isSrvA = stA ? stA.kind === 'server' : Boolean((activeCrProfile.ibServer || activeCrProfile.ibRef) && !activeCrProfile.ibFilePath);
          const stB = activeCrProfile.devBaseStandId ? standsMap[activeCrProfile.devBaseStandId] : null;
          const isSrvB = activeCrProfile.devBaseKind === 'server' || stB?.kind === 'server' || Boolean((activeCrProfile.devBaseServer || activeCrProfile.devBaseRef) && !activeCrProfile.devBasePath);
          const out = [];
          if (isSrvA && activeCrProfile.ibAuthMode === 'none') out.push('База А');
          if (isSrvB && activeCrProfile.devBaseAuthMode === 'none') out.push('База Б');
          return out;
        })();

        const showBgJob = Boolean(
          crBgJob && (!activeCrProfile?.id || !crBgJob.profileId || crBgJob.profileId === '_default' || crBgJob.profileId === activeCrProfile.id),
        );

        return h(
          'div',
          { className: 'card', 'data-testid': 'cr-sandbox-card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
          h(
            'div',
            { className: 'between' },
            h(
              'div',
              { className: 'row' },
              h('h2', null, 'Хранилище конфигураций 1С (CR-песочница)'),
              activeCrProfile && h(Badge, { ok: true, label: activeCrProfile.name || activeCrProfile.id }),
              cfeList.map((b, i) => h('span', { key: b.id || `cfe-${i}`, className: 'badge mono' }, `CFE:${b.extensionName || b.repoName || b.id}`)),
            ),
            h(
              'div',
              { className: 'row' },
              h('button', {
                type: 'button',
                className: 'primary mini',
                'data-testid': 'btn-add-cr-profile',
                onClick: () => openDrawer('cr-profile', null),
              }, '+ Профиль ХР'),
            ),
          ),

          activeCrProfile
            ? h(
                'div',
                { className: 'subcard', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
                h(
                  'div',
                  { className: 'between' },
                  h(
                    'div',
                    { className: 'mono muted trunc', style: { fontSize: 11.5, maxWidth: 680 } },
                    `А: ${baseALabel} → Б: ${baseBLabel} · XML: ${activeCrProfile.workspaceDir || '—'}`,
                  ),
                  h(
                    'div',
                    { className: 'row', style: { gap: 6 } },
                    slotsList.length > 0 && h(
                      'label',
                      { style: { display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11.5 } },
                      h('span', { className: 'muted' }, 'Слот:'),
                      h(
                        'select',
                        {
                          'data-testid': 'cr-slot-select',
                          className: 'mono',
                          style: { width: 'auto', minHeight: 24, padding: '1px 6px', fontSize: 11.5 },
                          value: activeCrProfile.activeSlotId || '',
                          onChange: async (e) => {
                            const nextSlotId = e.target.value;
                            await callPost('/open-1c-kit/cr/profile', {
                              action: 'upsert',
                              profile: { ...activeCrProfile, activeSlotId: nextSlotId },
                              slotId: nextSlotId,
                            });
                          },
                        },
                        h('option', { value: '' }, '— основной контур —'),
                        slotsList.map((s) => h('option', { key: s.id, value: s.id }, `${s.name || s.id}${s.branch ? ` (${s.branch})` : ''}`)),
                      ),
                    ),
                    h('button', {
                      type: 'button',
                      className: 'mini',
                      'data-testid': 'cr-release-base-a',
                      disabled: loading,
                      title: CR_ACTION_TOOLTIPS.release_base_a,
                      onClick: async () => {
                        if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
                          if (!window.confirm('Снять мягкую блокировку Базы А? Убедитесь, что изменения из Базы А уже помещены в ХР.')) return;
                        }
                        await callPost('/open-1c-kit/cr/profile', {
                          action: 'release_base_a',
                          profileId: activeCrProfile.id,
                        });
                      },
                    }, '🔓 Снять блок. Базы А'),
                  ),
                ),

                serverNoneWarnBases.length > 0 && h(
                  'div',
                  { className: 'probe-box warn', 'data-testid': 'cr-server-none-auth-warn', style: { marginTop: 0 } },
                  h(
                    'span',
                    null,
                    `ℹ ${serverNoneWarnBases.join(' и ')}: режим «Без авторизации» работает только для пустых баз без пользователей 1С; иначе фоновый 1cv8 остановится на окне входа. Выберите «Доменная ОС (/WA+)», «Логин/пароль 1С» или нажмите «🔑 Активировать ibcmd».`,
                  ),
                ),

                h(
                  'div',
                  { className: 'row', 'data-testid': 'cr-actions-bar', style: { gap: 6 } },
                  CR_QUICK_ACTIONS.map(([op, lbl]) => {
                    const ttl = CR_ACTION_TOOLTIPS[op] || '';
                    const runBadge = formatCrRunBadge(activeRuns[op]);
                    return h(
                      'button',
                      {
                        key: op,
                        type: 'button',
                        className: op === 'sync_and_apply' ? 'mini primary' : 'mini',
                        'data-testid': `cr-op-${op}`,
                        disabled: loading || Boolean(crBgJob?.inProgress),
                        title: runBadge ? `${ttl}\n\nПоследний запуск: ${runBadge}` : ttl,
                        onClick: () => handleRunCrOp(op, lbl, activeCrProfile.id, activeCrProfile.activeSlotId || ''),
                      },
                      runBadge ? `${lbl} (${runBadge})` : lbl,
                    );
                  }),
                ),

                showBgJob && h(
                  'div',
                  { className: 'banner', 'data-testid': 'cr-bg-progress', style: { padding: '7px 10px' } },
                  h(
                    'div',
                    { style: { display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: '1 1 240px' } },
                    h('strong', null, `${crBgJob.inProgress ? '⏳ ' : (crBgJob.status === 'completed' || crBgJob.ok ? '✓ ' : '⚠ ')}${crBgJob.summary || crBgJob.stageLabel || crBgJob.stage || crBgJob.operation || 'Задача CR'}`),
                    crBgJob.inProgress && h('span', { className: 'muted', style: { fontSize: 11 } }, 'до 60 мин, можно прервать'),
                    crBgJob.lastLog && h('span', { className: 'mono muted trunc', style: { fontSize: 11 } }, crBgJob.lastLog),
                  ),
                  crBgJob.inProgress
                    ? h('button', {
                        type: 'button',
                        className: 'mini danger',
                        'data-testid': 'cr-bg-cancel',
                        onClick: async () => {
                          const res = await callPost('/open-1c-kit/cr/op', {
                            operation: 'job_cancel',
                            jobId: crBgJob.jobId,
                            profileId: crBgJob.profileId || activeCrProfile.id,
                          }, { refresh: false, silentNotice: true });
                          setCrBgJob(res?.jobId ? res : { ...crBgJob, inProgress: false, status: 'cancelled', summary: 'Задача остановлена' });
                        },
                      }, '⏹ Остановить')
                    : h('button', {
                        type: 'button',
                        className: 'mini',
                        'data-testid': 'cr-bg-dismiss',
                        title: 'Скрыть уведомление',
                        onClick: () => setCrBgJob(null),
                      }, '✕'),
                ),
              )
            : h('div', { className: 'subcard muted' }, 'Профили Хранилища 1С пока не настроены. Нажмите «+ Профиль ХР», чтобы привязать Базу А (ХР), Git XML и Базу Б (ibcmd).'),

          crProfiles.length >= 2 && h(
            'div',
            { className: 'row', 'data-testid': 'cr-profile-switcher' },
            h('span', { className: 'muted', style: { fontWeight: 600 } }, 'Профиль ХР:'),
            crProfiles.map((p) => {
              const isAct = p.id === activeCrId;
              return h(
                'button',
                {
                  key: p.id,
                  type: 'button',
                  className: `mini ${isAct ? 'primary' : ''}`,
                  'data-testid': `cr-profile-pill-${p.id}`,
                  disabled: loading || isAct,
                  onClick: () => callPost('/open-1c-kit/cr/profile', { action: 'switch', profileId: p.id }),
                },
                `${isAct ? '★ ' : ''}${p.name || p.id}${p.repoName ? ` (${p.repoName})` : ''}`,
              );
            }),
          ),

          crProfiles.length > 0 && h(
            'div',
            { style: { overflowX: 'auto' } },
            h(
              'table',
              { 'data-testid': 'cr-profiles-table' },
              h(
                'thead',
                null,
                h('tr', null, h('th', null, 'Профиль'), h('th', null, 'Хранилище 1С (CR)'), h('th', null, 'База А → XML → База Б'), h('th', null, 'Действия')),
              ),
              h(
                'tbody',
                null,
                crProfiles.map((p) => {
                  const isAct = p.id === activeCrId;
                  const delConf = confirmDeleteCrId === p.id;
                  return h(
                    'tr',
                    { key: p.id, 'data-testid': `cr-profile-row-${p.id}`, style: isAct ? { background: 'var(--okm-accent-soft)' } : undefined },
                    h(
                      'td',
                      null,
                      h('div', { style: { fontWeight: 600 } }, p.name || p.id),
                      h('div', { className: 'row', style: { gap: 4, marginTop: 2 } }, h('span', { className: 'mono muted' }, p.id), isAct && h(Badge, { ok: true, label: 'активный' })),
                    ),
                    h(
                      'td',
                      null,
                      h('div', { className: 'mono' }, `tcp://${p.repoHost || 'cr-server.local'}:${p.repoPort || 1542}/${p.repoName || '?'}`),
                      p.repoUser && h('div', { className: 'muted' }, `польз.: ${p.repoUser}${p.repoPasswordEnv ? ` · ${p.repoPasswordEnv}` : ''}`),
                    ),
                    h(
                      'td',
                      { className: 'mono muted', style: { fontSize: 11.5 } },
                      h('div', null, `А: ${describeCrBase((p.ibServer || p.ibRef) && !p.ibFilePath ? 'server' : 'file', p.standId, p.ibFilePath, p.ibServer, p.ibRef, standsMap)}`),
                      h('div', null, `XML: ${p.workspaceDir || '—'}`),
                      h('div', null, `Б: ${describeCrBase(p.devBaseKind || 'file', p.devBaseStandId, p.devBasePath, p.devBaseServer, p.devBaseRef, standsMap)}`),
                    ),
                    h(
                      'td',
                      { style: { whiteSpace: 'nowrap' } },
                      h(
                        'div',
                        { className: 'row', style: { gap: 4, flexWrap: 'nowrap' } },
                        !isAct && h('button', { type: 'button', className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/cr/profile', { action: 'switch', profileId: p.id }) }, '★'),
                        h('button', { type: 'button', className: 'mini', 'data-testid': `cr-profile-edit-${p.id}`, onClick: () => openDrawer('cr-profile', p.id), title: 'Редактировать профиль ХР' }, '✎'),
                        delConf
                          ? h(
                              'div',
                              { className: 'row', style: { gap: 4 } },
                              h('button', {
                                type: 'button',
                                className: 'mini danger',
                                disabled: loading,
                                onClick: async () => {
                                  await callPost('/open-1c-kit/cr/profile', { action: 'remove', profileId: p.id });
                                  setConfirmDeleteCrId('');
                                },
                              }, 'Да'),
                              h('button', { type: 'button', className: 'mini', onClick: () => setConfirmDeleteCrId('') }, 'Нет'),
                            )
                          : h('button', { type: 'button', className: 'mini danger', onClick: () => setConfirmDeleteCrId(p.id) }, 'Удалить…'),
                      ),
                    ),
                  );
                }),
              ),
            ),
          ),
        );
      }

      function renderStandCard(sid, st) {
        const kind = st.kind || (st.file_path ? 'file' : st.server ? 'server' : 'http');
        const isDef = defaultStandId === sid;
        const typeLabel = kind === 'file' ? 'Файловая' : kind === 'server' ? 'Сервер 1С' : 'HTTP';
        const connText = kind === 'file' ? `File="${st.file_path}";` : kind === 'server' ? `Srvr="${st.server}";Ref="${st.ref}";` : (st.url || '—');
        const envInfo = standEnvStatus[sid] || { envName: st.password_env || 'ONEC_STAND_PASSWORD', isSet: false };
        const probe = standProbes[sid] || null;
        const menuOpen = openStandMenuId === sid;
        const delConfirm = confirmDeleteStandId === sid;

        return h(
          'div',
          { key: sid, className: `subcard ${isDef ? 'active' : ''}`, style: { display: 'flex', flexDirection: 'column', gap: 6 } },
          h(
            'div',
            { className: 'between' },
            h(
              'div',
              { className: 'row', style: { minWidth: 0 } },
              h('strong', null, `${isDef ? '★ ' : ''}${sid}`),
              h(Badge, { neutral: true, label: `${typeLabel} · ${st.role || 'dev'}${st.allow_write ? ' · запись' : ' · чтение'}` }),
              kind === 'server' && st.auth_mode === 'windows' && h(Badge, { info: true, label: 'Windows (/WA+)' }),
              viewScope === '__all__' && st.workspace && h(Badge, { info: true, label: `проект: ${st.workspace}` }),
              st.url && kind !== 'http' && h(Badge, { ok: true, label: 'HTTP' }),
            ),
            h(
              'div',
              { className: 'row' },
              h('button', {
                className: 'mini',
                disabled: loading,
                onClick: async () => {
                  const res = await callPost('/open-1c-kit/stand/ping', {
                    kind,
                    file_path: st.file_path || '',
                    server: st.server || '',
                    ref: st.ref || '',
                    url: st.url || '',
                    user: st.user || '',
                    password_env: st.password_env || '',
                  }, { refresh: false, silentNotice: true });
                  setStandProbes((prev) => ({ ...prev, [sid]: res }));
                },
              }, 'Проверить'),
              h('button', { className: 'mini', onClick: () => openDrawer('stand', sid), title: 'Редактировать' }, '✎'),
              h('button', {
                className: 'mini',
                onClick: () => {
                  setOpenStandMenuId(menuOpen ? '' : sid);
                  setConfirmDeleteStandId('');
                },
                title: 'Ещё',
              }, '⋯'),
            ),
          ),
          menuOpen && h(
            'div',
            { className: 'card between', style: { padding: '8px 10px' } },
            h(
              'div',
              { className: 'row' },
              !isDef && h('button', {
                className: 'mini',
                disabled: loading,
                onClick: async () => {
                  await callPost('/open-1c-kit/stand/default', { id: sid, projectRoot });
                  setOpenStandMenuId('');
                },
              }, 'Сделать основным'),
              h('button', { className: 'mini', onClick: () => { setOpenStandMenuId(''); openDrawer('stand', sid); } }, 'Настроить HTTP / параметры'),
            ),
            delConfirm
              ? h(
                  'div',
                  { className: 'row' },
                  h('span', { className: 'muted' }, `Удалить «${sid}»?`),
                  h('button', {
                    className: 'mini danger',
                    disabled: loading,
                    onClick: async () => {
                      await callPost('/open-1c-kit/stand/delete', { id: sid, projectRoot });
                      setConfirmDeleteStandId('');
                      setOpenStandMenuId('');
                    },
                  }, 'Да'),
                  h('button', { className: 'mini', onClick: () => setConfirmDeleteStandId('') }, 'Нет'),
                )
              : h('button', { className: 'mini danger', onClick: () => setConfirmDeleteStandId(sid) }, 'Удалить стенд…'),
          ),
          h(
            'div',
            { className: 'between muted' },
            h('span', { className: 'mono trunc', title: connText, style: { maxWidth: 520 } }, `${connText}${kind !== 'http' && st.url ? ` · ${st.url}` : ''}`),
            h(
              'div',
              { className: 'row' },
              (st.user || st.password_env)
                ? h('span', null, `${st.user || '—'} · `, h('code', { className: 'mono' }, st.password_env || 'без пароля'))
                : h('span', null, 'без пароля'),
              st.password_env && (envInfo.isSet
                ? h(Badge, { ok: true, label: 'env ✓' })
                : h(Badge, { warn: true, label: 'env ?', onClick: () => setEnvHelpStandId(envHelpStandId === sid ? '' : sid) })),
            ),
          ),
          envHelpStandId === sid && h(
            'div',
            { className: 'probe-box warn' },
            h('span', null, `Переменная ${envInfo.envName} не задана в процессе DSH. Задайте её через PowerShell (Read-Host -AsSecureString) и перезапустите DSH.`),
            h('button', {
              className: 'mini',
              onClick: () => copyToClipboard(`$p = Read-Host -AsSecureString "Пароль ${sid}"; [Environment]::SetEnvironmentVariable("${envInfo.envName}", [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p)), "User")`, `PowerShell команда для ${envInfo.envName}`),
            }, 'Копировать'),
          ),
          probe && h(
            'div',
            { className: `probe-box ${probe.ok ? 'ok' : 'err'}` },
            h(
              'span',
              null,
              probe.kind === 'file'
                ? (probe.ok ? `✓ Файловая база найдена (1Cv8.1CD)${probe.httpOk === true ? ' · HTTP OK' : probe.httpOk === false ? ' · HTTP не отвечает' : ''}` : (probe.error || 'Недоступна'))
                : probe.kind === 'server'
                  ? (probe.ok ? `✓ ${probe.message || probe.connectionString}${probe.httpOk === true ? ' · HTTP OK' : probe.httpOk === false ? ' · HTTP не отвечает' : ''}` : (probe.error || 'Ошибка'))
                  : (probe.ok ? `✓ Стенд доступен (HTTP ${probe.status}${probe.armed === true ? ' · метка ✓' : ''})` : `Стенд недоступен: ${probe.error || probe.status}`),
            ),
            h('button', { className: 'close-x', onClick: () => setStandProbes((prev) => { const n = { ...prev }; delete n[sid]; return n; }) }, '×'),
          ),
        );
      }

      function renderProjectSelector() {
        const n = wsEntries.length;
        if (n === 0) return null;
        if (n <= 5) {
          return h(
            'div',
            { className: 'card between', style: { padding: '8px 10px' } },
            h(
              'div',
              { className: 'row' },
              h('span', { className: 'muted', style: { fontWeight: 600 } }, 'Проект:'),
              wsEntries.map(([name]) => {
                const cnt = Object.values(standsMap).filter((s) => s.workspace === name).length;
                const isDef = liteState.active === name;
                return h(
                  'button',
                  {
                    key: name,
                    className: viewScope === name ? 'primary mini' : 'mini',
                    onClick: () => setViewScope(name),
                  },
                  `${isDef ? '★ ' : ''}${name} (${cnt})`,
                );
              }),
              unlinkedStands.length > 0 && h('button', { className: viewScope === '__unlinked__' ? 'primary mini' : 'mini', onClick: () => setViewScope('__unlinked__') }, `Без проекта (${unlinkedStands.length})`),
              n > 1 && h('button', { className: viewScope === '__all__' ? 'primary mini' : 'mini', onClick: () => setViewScope('__all__') }, `Все (${n})`),
            ),
            h('button', { className: 'mini', 'data-testid': 'btn-add-project', onClick: () => openDrawer('project', null) }, '+ Новый проект'),
          );
        }

        const filtered = wsEntries.filter(([name]) => name.toLowerCase().includes(projSearch.toLowerCase()));
        const curLabel = viewScope === '__unlinked__' ? `Без проекта (${unlinkedStands.length})` : viewScope === '__all__' ? `Все (${n})` : viewScope;
        return h(
          'div',
          { className: 'card between', style: { padding: '8px 10px', position: 'relative' } },
          h(
            'div',
            { className: 'row' },
            h('span', { className: 'muted', style: { fontWeight: 600 } }, `Проект (${n}):`),
            h('button', { className: 'mini', onClick: () => setProjMenuOpen(!projMenuOpen) }, `${curLabel} ▾`),
            unlinkedStands.length > 0 && h('button', { className: viewScope === '__unlinked__' ? 'primary mini' : 'mini', onClick: () => { setViewScope('__unlinked__'); setProjMenuOpen(false); } }, `Без проекта (${unlinkedStands.length})`),
            h('button', { className: viewScope === '__all__' ? 'primary mini' : 'mini', onClick: () => { setViewScope('__all__'); setProjMenuOpen(false); } }, 'Все'),
          ),
          h('button', { className: 'mini', 'data-testid': 'btn-add-project', onClick: () => openDrawer('project', null) }, '+ Новый проект'),
          projMenuOpen && h(
            'div',
            { className: 'pop-menu' },
            h('input', { placeholder: `Поиск среди ${n} проектов...`, value: projSearch, onChange: (e) => setProjSearch(e.target.value) }),
            h(
              'div',
              { style: { maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 4 } },
              filtered.map(([name]) => {
                const cnt = Object.values(standsMap).filter((s) => s.workspace === name).length;
                const ftsWs = ftsInfo.workspaces?.[name] || {};
                return h(
                  'button',
                  {
                    key: name,
                    className: viewScope === name ? 'primary mini between' : 'mini between',
                    style: { width: '100%' },
                    onClick: () => { setViewScope(name); setProjMenuOpen(false); },
                  },
                  h('span', { className: 'trunc' }, `${liteState.active === name ? '★ ' : ''}${name}`),
                  h('span', { className: 'muted' }, `баз: ${cnt} · ${ftsWs.exists ? `${ftsWs.sizeMb} МБ` : 'нет индекса'}`),
                );
              }),
            ),
          ),
        );
      }

      function renderStandsSection(list, title = 'Базы 1С и стенды') {
        return h(
          'div',
          { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
          h(
            'div',
            { className: 'between' },
            h('h2', null, title),
            h(
              'div',
              { className: 'row' },
              h('button', { className: 'link', onClick: () => openDrawer('db-cfe-admin') }, '? Справка о стендах'),
              h('button', { className: 'mini', onClick: () => openDrawer('ibases') }, 'Импорт из ibases.v8i'),
              h('button', { className: 'primary mini', 'data-testid': 'btn-add-stand', onClick: () => openDrawer('stand', null) }, '+ Добавить базу / стенд'),
            ),
          ),
          list.length > 0
            ? h('div', { style: { display: 'flex', flexDirection: 'column', gap: 8 } }, list.map(([sid, st]) => renderStandCard(sid, st)))
            : h('div', { className: 'subcard muted' }, 'Базы 1С и стенды пока не добавлены. Добавьте вручную или импортируйте из ibases.v8i.'),
        );
      }

      function renderWorkTab() {
        const selectedWs = viewScope && !viewScope.startsWith('__') ? liteState.workspaces?.[viewScope] : null;
        const selectedMeta = viewScope && !viewScope.startsWith('__') ? status?.workspaceMeta?.[viewScope] : null;
        const selectedRules = viewScope && !viewScope.startsWith('__') ? (status?.projectRulesByWorkspace?.[viewScope] || {}) : {};
        const selectedFts = viewScope && !viewScope.startsWith('__') ? (ftsInfo.workspaces?.[viewScope] || {}) : {};

        return h(
          'div',
          { style: { display: 'flex', flexDirection: 'column', gap: 12 } },

          // Onboarding only when components missing
          missingComponents && h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
            h(
              'div',
              { className: 'between' },
              h('div', null, h('h2', null, 'Быстрый старт · Первичная установка'), h('span', { className: 'muted' }, 'Скрывается автоматически после установки всех компонентов')),
              h('button', { className: 'primary mini', disabled: loading, onClick: () => callPost('/open-1c-kit/install-missing') }, 'Установить недостающие'),
            ),
            h(
              'div',
              { className: 'grid3' },
              h('div', { className: 'subcard between' }, h('span', null, '1. Python MCP (uv)'), h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/mcp-setup') }, mcpInstalled ? '✓ Готово' : 'Установить')),
              h('div', { className: 'subcard between' }, h('span', null, '2. Анализатор BSL'), h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/bsl-setup', { engine: bslEngine === 'bsl-ls' ? 'bsl-ls' : 'bsl-analyzer' }) }, bslInstalled ? '✓ Готов' : 'Скачать BSL')),
              h('div', { className: 'subcard between' }, h('span', null, '3. ripgrep (rg.exe)'), h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/rg-setup') }, rgInstalled ? '✓ Готов' : 'Скачать')),
            ),
          ),

          // shared_http banner
          oneCLiteMode === 'shared_http' && h(
            'div',
            { className: 'card between' },
            h(
              'div',
              { className: 'row' },
              h(Badge, { info: true, label: 'Общий сервер команды (HTTP)' }),
              h('code', { className: 'mono' }, oneCLiteUrl || 'URL не указан'),
              oneCLiteTokenEnv && h(Badge, { ok: tokenStatus.isSet, warn: !tokenStatus.isSet, label: tokenStatus.isSet ? `${oneCLiteTokenEnv} ✓` : `${oneCLiteTokenEnv} не задан` }),
            ),
            h('button', { className: 'mini', onClick: () => setActiveTab('env') }, 'Настроить в Среде →'),
          ),

          renderProjectSelector(),

          // 0 local projects
          wsEntries.length === 0 && h(
            'div',
            { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
            h(
              'div',
              { className: 'card between' },
              h('div', null, h('h2', null, oneCLiteMode === 'shared_http' ? 'Локальные выгрузки не подключены' : 'Проекты 1С ещё не добавлены'), h('span', { className: 'muted' }, 'Добавьте папку выгрузки XML/EDT или работайте только со стендами и правилами ниже.')),
              h('button', { className: 'primary mini', 'data-testid': 'btn-add-project', onClick: () => openDrawer('project', null) }, '+ Добавить проект 1С'),
            ),
            renderStandsSection(Object.entries(standsMap), 'Базы 1С и стенды'),
            renderCrCard(),
            h(
              'div',
              { className: 'card between' },
              h(
                'div',
                null,
                h('div', { className: 'row' }, h('h2', null, 'Рабочий каталог и правила проекта'), h(Badge, { info: true, label: 'Наследует: Общие правила команды' })),
                h('div', { className: 'muted', style: { marginTop: 4 } }, `Каталог DSH: ${projectRoot || '.'} · Префикс: ${status?.projectRules?.devPrefix || '—'}`),
              ),
              h(
                'div',
                { className: 'row' },
                h('button', { className: 'mini', 'data-testid': 'btn-agent-preview', onClick: () => openDrawer('agent-preview', '__fallback__') }, '👁 Что увидит агент'),
                h('button', { className: 'mini', onClick: () => openDrawer('project-rules', '__fallback__') }, '✎ Каталог и правила'),
              ),
            ),
          ),

          // Unlinked stands view
          wsEntries.length > 0 && viewScope === '__unlinked__' && h(
            'div',
            { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
            renderStandsSection(unlinkedStands, 'Базы 1С без привязки к проекту'),
            renderCrCard(),
          ),

          // All projects overview
          wsEntries.length > 0 && (viewScope === '__all__' || (!selectedWs && viewScope !== '__unlinked__')) && h(
            'div',
            { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
            h(
              'div',
              { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
              h('div', { className: 'between' }, h('h2', null, `Все проекты 1С (${wsEntries.length})`), h('button', { className: 'mini', onClick: () => openDrawer('project', null) }, '+ Новый проект')),
              h(
                'div',
                { className: 'grid2' },
                wsEntries.map(([name, ws]) => {
                  const ftsWs = ftsInfo.workspaces?.[name] || {};
                  const isDef = liteState.active === name;
                  return h(
                    'div',
                    { key: name, className: `subcard ${isDef ? 'active' : ''}`, style: { display: 'flex', flexDirection: 'column', gap: 4 } },
                    h('div', { className: 'between' }, h('strong', null, `${isDef ? '★ ' : ''}${name}`), h('button', { className: 'mini', onClick: () => setViewScope(name) }, 'Открыть')),
                    h('div', { className: 'muted mono trunc', title: ws.root || ws.repo }, ws.root || (ws.repo ? `Git mirror: ${ws.repo}` : 'путь не указан')),
                    h('div', { className: 'muted' }, ftsWs.building ? 'Идёт индексация…' : ftsWs.exists ? `Индекс ${ftsWs.sizeMb} МБ` : 'Индекс не создан'),
                  );
                }),
              ),
            ),
            renderStandsSection(Object.entries(standsMap), `Все базы и стенды (${Object.keys(standsMap).length})`),
            renderCrCard(),
          ),

          // Single selected project Workspace view
          selectedWs && h(
            'div',
            { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
            h(
              'div',
              { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
              h(
                'div',
                { className: 'between' },
                h(
                  'div',
                  { className: 'row' },
                  h('h2', null, viewScope),
                  h(Badge, { neutral: true, label: `workspace: ${viewScope} ❐`, title: 'Скопировать имя workspace для агента', onClick: () => copyToClipboard(viewScope, `workspace "${viewScope}"`) }),
                  liteState.active === viewScope
                    ? h(Badge, { ok: true, label: '★ По умолчанию' })
                    : h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/workspace/active', { name: viewScope }) }, 'По умолчанию'),
                  selectedMeta?.format && selectedMeta.format !== 'unknown' && h(Badge, { info: true, label: selectedMeta.format === 'edt' ? '1C:EDT' : 'XML' }),
                  selectedWs.repo && h(Badge, { neutral: true, label: `Git: ${selectedWs.branch || 'main'}` }),
                  selectedFts.building
                    ? h(Badge, { info: true, label: 'Идёт индексация…' })
                    : h(Badge, { ok: Boolean(selectedFts.exists), neutral: !selectedFts.exists, label: selectedFts.exists ? `Индекс ${selectedFts.sizeMb} МБ` : 'Индекс не создан' }),
                ),
                h(
                  'div',
                  { className: 'row' },
                  selectedMeta?.projectRoot && h('button', { className: 'mini', onClick: () => copyToClipboard(selectedMeta.projectRoot, 'путь для сессии DSH') }, '📁 Путь для DSH ❐'),
                  oneCLiteMode === 'local_stdio' && h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/onec-lite/reindex', { workspace: viewScope }) }, '↻ Переиндексировать'),
                  h('button', { className: 'mini', 'data-testid': 'btn-edit-project', onClick: () => openDrawer('project', viewScope) }, '✎'),
                  confirmDeleteProj === viewScope
                    ? h(
                        'div',
                        { className: 'row' },
                        h('button', { className: 'mini danger', disabled: loading, onClick: async () => { await callPost('/open-1c-kit/workspace/delete', { name: viewScope }); setConfirmDeleteProj(''); } }, 'Да, удалить'),
                        h('button', { className: 'mini', onClick: () => setConfirmDeleteProj('') }, 'Нет'),
                      )
                    : h('button', { className: 'mini danger', onClick: () => setConfirmDeleteProj(viewScope) }, 'Удалить…'),
                ),
              ),
              h(
                'div',
                { className: 'between muted' },
                h('span', { className: 'trunc', title: selectedWs.root || selectedWs.repo }, `${selectedWs.root ? 'Выгрузка:' : 'Git mirror:'} `, h('span', { className: 'mono' }, selectedWs.root || selectedWs.repo || '—')),
                h('div', { className: 'row' }, h('span', null, 'CFE:'), renderCfeChips(selectedWs.ext_roots)),
              ),
            ),

            renderStandsSection(Object.entries(standsMap).filter(([, st]) => st.workspace === viewScope), `Базы 1С и стенды проекта «${viewScope}»`),

            renderCrCard(),

            h(
              'div',
              { className: 'card between' },
              h(
                'div',
                { style: { minWidth: 0 } },
                h('div', { className: 'row' }, h('h2', null, 'Проектные правила'), h(Badge, { info: true, label: 'Наследует: Общие правила команды' })),
                h('div', { className: 'muted trunc', style: { marginTop: 4 } }, `Префикс: ${selectedRules.devPrefix || '—'} · ${selectedRules.configVersion || '—'} · ${selectedRules.cfeOnly !== false ? 'Только CFE' : 'Свободно'} · Каталог: ${selectedMeta?.projectRoot || '—'}`),
              ),
              h(
                'div',
                { className: 'row' },
                h('button', { className: 'mini', 'data-testid': 'btn-agent-preview', onClick: () => openDrawer('agent-preview', viewScope) }, '👁 Что увидит агент'),
                h('button', { className: 'mini', onClick: () => openDrawer('project-rules', viewScope) }, '✎ Правила проекта'),
              ),
            ),
          ),
        );
      }

      function renderTeamTab() {
        return h(
          'div',
          { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
            h('div', { className: 'between' }, h('h2', null, 'Роли и наборы скиллов DSH'), h('span', { className: 'muted' }, 'Изменение роли применяется кнопкой «Применить в DSH» в шапке')),
            h(
              'div',
              { className: 'grid3' },
              Object.entries(rolesMap).map(([roleId, spec]) => {
                const active = selectedRoles.includes(roleId);
                const skillsList = Array.isArray(spec.skills) ? spec.skills : [];
                return h(
                  'div',
                  {
                    key: roleId,
                    className: `role-card ${active ? 'active' : ''}`,
                    title: skillsList.join(', '),
                    onClick: () => {
                      setSelectedRoles((prev) => (prev.includes(roleId) ? prev.filter((r) => r !== roleId) : [...prev, roleId]));
                      markDshDirty('роли и скиллы DSH');
                    },
                  },
                  h(
                    'div',
                    null,
                    h('div', { className: 'between' }, h('strong', null, spec.title || roleId), h('input', { type: 'checkbox', checked: active, onChange: () => {} })),
                    h('div', { className: 'muted', style: { marginTop: 4 } }, spec.description || ''),
                  ),
                  h('div', { className: 'row' }, h('span', { className: 'badge' }, `скиллов: ${skillsList.length}`), spec.cc1cSkills && h(Badge, { ok: true, label: 'cc-1c-skills' })),
                );
              }),
            ),
          ),

          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
            h(
              'div',
              { className: 'between' },
              h('div', null, h('h2', null, 'Общие правила разработки команды'), h('span', { className: 'muted' }, 'Пишутся в ~/.onec-ai/team-rules/ и подключаются ко всем проектам через ~/.agents/AGENTS.md')),
              h(
                'div',
                { className: 'row' },
                globalRulesDirty && h(Badge, { warn: true, label: 'Есть несохранённые правки' }),
                h('button', {
                  className: 'primary mini',
                  disabled: loading,
                  onClick: async () => {
                    const res = await callPost('/open-1c-kit/global-rules/save', {
                      standards: globalStandards,
                      localDir: globalSourceDir,
                      repoUrl: globalRepoUrl,
                      branch: globalBranch,
                    });
                    if (res?.ok) {
                      setGlobalRulesDirty(false);
                      setGlobalSyncInfo(res.syncResult || null);
                    }
                  },
                }, 'Сохранить правила команды'),
              ),
            ),
            h('label', { className: 'field' }, 'Общие стандарты и запреты BSL / архитектуры', h('textarea', { rows: 2, value: globalStandards, placeholder: 'Например: запрещены запросы в циклах, обязателен Синтаксис-помощник...', onChange: (e) => { setGlobalStandards(e.target.value); setGlobalRulesDirty(true); } })),
            h(
              'div',
              { className: 'grid2' },
              h(PathInput, { label: 'Локальная папка общих правил (*.md)', value: globalSourceDir, placeholder: 'D:\\Team\\common-rules', onChange: (v) => { setGlobalSourceDir(v); setGlobalRulesDirty(true); }, onBrowse: () => pickFolder('Выберите папку общих правил', globalSourceDir, (p) => { setGlobalSourceDir(p); setGlobalRulesDirty(true); }) }),
              h(
                'div',
                { className: 'grid2' },
                h('label', { className: 'field' }, 'Git-репозиторий правил (URL)', h('input', { value: globalRepoUrl, placeholder: 'https://git.example.org/team/1c-rules.git', onChange: (e) => { setGlobalRepoUrl(e.target.value); setGlobalRulesDirty(true); } })),
                h('label', { className: 'field' }, 'Ветка', h('input', { value: globalBranch, placeholder: 'main', onChange: (e) => { setGlobalBranch(e.target.value); setGlobalRulesDirty(true); } })),
              ),
            ),
            h(
              'div',
              { className: 'between muted' },
              h('span', null, globalSyncInfo ? `Записано в team-rules/, внешних .md: ${globalSyncInfo.externalFilesCopied || 0}` : 'Новые правила подхватываются в новых сессиях DSH.'),
              h('button', { className: 'link', onClick: () => setActiveTab('env') }, `Фоновый демон: ${schedMinutes ? `каждые ${schedMinutes} мин` : 'выкл'} →`),
            ),
          ),

          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
            h(
              'div',
              { className: 'between' },
              h('h2', null, 'Пресет команды (team-preset.json, без паролей и локальных путей)'),
              h(
                'div',
                { className: 'row' },
                h('button', {
                  className: 'mini',
                  disabled: loading,
                  onClick: async () => {
                    try {
                      const res = await apiFetch(`${baseUrl()}/open-1c-kit/preset/export`);
                      const data = await readJsonSafe(res);
                      if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
                      setPresetText(JSON.stringify(data.preset, null, 2));
                      showNotice('Пресет команды выгружен');
                    } catch (err) {
                      showNotice(`Ошибка экспорта: ${err.message || err}`, true);
                    }
                  },
                }, 'Экспорт пресета'),
                h('button', {
                  className: 'mini',
                  disabled: !presetText.trim(),
                  onClick: () => {
                    const blob = new Blob([presetText], { type: 'application/json;charset=utf-8' });
                    const a = document.createElement('a');
                    a.href = URL.createObjectURL(blob);
                    a.download = 'team-preset.json';
                    a.click();
                    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
                  },
                }, 'Скачать .json'),
                h('button', { className: 'mini', disabled: loading, onClick: () => fileInputRef.current?.click() }, 'Загрузить файл'),
                h('button', {
                  className: 'primary mini',
                  disabled: loading || !presetText.trim(),
                  onClick: async () => {
                    try {
                      const parsed = JSON.parse(presetText);
                      const res = await callPost('/open-1c-kit/preset/import', { preset: parsed }, { syncForms: true });
                      if (res?.ok) {
                        markDshDirty('импорт пресета команды');
                        setPresetReport('Пресет применён. Для безопасности allow_write на импортированных стендах сброшен в false. Проверьте локальные пути, env паролей и нажмите «Применить в DSH».');
                      }
                    } catch {
                      showNotice('Некорректный JSON пресета. Проверьте синтаксис.', true);
                    }
                  },
                }, 'Импорт пресета'),
              ),
            ),
            h('input', {
              ref: fileInputRef,
              type: 'file',
              accept: '.json,application/json',
              style: { display: 'none' },
              onChange: async (e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                setPresetText(await file.text());
              },
            }),
            presetReport && h('div', { className: 'probe-box warn' }, h('span', null, presetReport)),
            h(
              'details',
              null,
              h('summary', null, 'Просмотр / вставка JSON вручную'),
              h('textarea', {
                rows: 6,
                style: { marginTop: 8 },
                className: 'mono',
                placeholder: 'Нажмите «Экспорт пресета», загрузите .json-файл или вставьте JSON...',
                value: presetText,
                onChange: (e) => setPresetText(e.target.value),
              }),
            ),
          ),
        );
      }

      function renderEnvTab() {
        return h(
          'div',
          { style: { display: 'flex', flexDirection: 'column', gap: 12 } },

          // onec_lite settings + shared HTTP + detect
          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
            h(
              'div',
              { className: 'between' },
              h('div', { className: 'row' }, h('h2', null, 'Поиск по коду 1С (onec_lite)'), h(Badge, { ok: Boolean(tools['onec-lite']?.ok || onecLitePath), warn: !(tools['onec-lite']?.ok || onecLitePath), label: onecLitePath ? 'Путь задан' : (tools['onec-lite']?.ok ? 'onec-lite.exe (авто)' : 'Не установлен') })),
              h(
                'div',
                { className: 'seg' },
                h('button', { className: oneCLiteMode === 'local_stdio' ? 'active' : '', onClick: () => { setOneCLiteMode('local_stdio'); setRemoteProbe(null); markDshDirty('режим поиска кода'); } }, 'Локально на этом ПК'),
                h('button', { className: oneCLiteMode === 'shared_http' ? 'active' : '', onClick: () => { setOneCLiteMode('shared_http'); markDshDirty('режим поиска кода'); } }, 'Общий сервер команды'),
              ),
            ),
            oneCLiteMode === 'shared_http' && h(
              'div',
              { className: 'subcard', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
              h(
                'div',
                { className: 'grid2' },
                h('label', { className: 'field' }, 'URL общего сервера (HTTP)', h('input', { placeholder: 'http://127.0.0.1:8765/mcp', value: oneCLiteUrl, onChange: (e) => { setOneCLiteUrl(e.target.value); markDshDirty('URL общего сервера'); } })),
                h(
                  'label',
                  { className: 'field' },
                  'Имя переменной токена (не сам токен!)',
                  h(
                    'div',
                    { className: 'row' },
                    h('input', { style: { flex: 1 }, placeholder: 'ONEC_LITE_TOKEN', value: oneCLiteTokenEnv, onChange: (e) => { setOneCLiteTokenEnv(e.target.value); markDshDirty('токен общего сервера'); } }),
                    oneCLiteTokenEnv && h(Badge, { ok: tokenStatus.isSet, warn: !tokenStatus.isSet, label: tokenStatus.isSet ? '✓' : 'не задан' }),
                    h('button', {
                      className: 'mini',
                      disabled: loading,
                      onClick: async () => {
                        const res = await callPost('/open-1c-kit/onec-lite/test-remote', { url: oneCLiteUrl, tokenEnv: oneCLiteTokenEnv }, { refresh: false, silentNotice: true });
                        setRemoteProbe(res);
                      },
                    }, 'Проверить сервер'),
                  ),
                ),
              ),
              remoteProbe && h('div', { className: `probe-box ${remoteProbe.ok ? 'ok' : 'err'}` }, h('span', null, remoteProbe.ok ? `✓ Доступен (${remoteProbe.adminUrl}): active="${remoteProbe.active || '-'}", проекты: ${(remoteProbe.workspaces || []).join(', ') || 'нет'}` : `Ошибка: ${remoteProbe.error}`)),
            ),
            h(
              'details',
              null,
              h('summary', null, 'Расширенные параметры поиска (автопоиск, путь, папка индексов, ripgrep)'),
              h(
                'div',
                { style: { marginTop: 8, display: 'flex', flexDirection: 'column', gap: 8 } },
                h(
                  'div',
                  { className: 'row', style: { alignItems: 'flex-end' } },
                  h('div', { style: { flex: 1, minWidth: 240 } }, h(PathInput, { label: 'Путь к onec-lite.exe (пусто = авто)', value: onecLitePath, placeholder: 'onec-lite.exe', onChange: (v) => { setOnecLitePath(v); markDshDirty('путь onec-lite'); } })),
                  h('button', {
                    className: 'mini',
                    disabled: loading,
                    onClick: async () => {
                      const res = await callPost('/open-1c-kit/onec-lite/detect', {}, { refresh: false, silentNotice: true });
                      if (res?.ok) setLiteDetected(res.detected);
                    },
                  }, '🔍 Автопоиск onec_lite'),
                ),
                liteDetected && h(
                  'div',
                  { className: 'probe-box ok', style: { flexDirection: 'column', alignItems: 'stretch' } },
                  h('strong', null, 'Найденные экземпляры onec_lite:'),
                  (liteDetected.binaries || []).map((b) => h('div', { key: b.path, className: 'between' }, h('span', { className: 'mono' }, `CLI: ${b.path}`), h('button', { className: 'mini', onClick: () => { setOnecLitePath(b.path); markDshDirty('путь onec-lite'); } }, 'Подставить'))),
                  (liteDetected.httpServers || []).map((s) => h('div', { key: s.url, className: 'between' }, h('span', { className: 'mono' }, `HTTP: ${s.url} (${(s.workspaces || []).join(', ') || '-'})`), h('button', { className: 'mini', onClick: () => { setOneCLiteMode('shared_http'); setOneCLiteUrl(s.url); markDshDirty('режим поиска кода'); } }, 'Подключить HTTP'))),
                  !(liteDetected.binaries?.length || liteDetected.httpServers?.length) && h('span', { className: 'muted' }, 'Экземпляры не найдены.'),
                ),
                h(
                  'div',
                  { className: 'grid2' },
                  h(PathInput, { label: 'Папка поисковых индексов', value: oneCLiteFtsDir, placeholder: '~/.onec-lite/fts', onChange: (v) => { setOneCLiteFtsDir(v); markDshDirty('папка индексов'); }, onBrowse: () => pickFolder('Выберите папку для индексов', oneCLiteFtsDir, (p) => { setOneCLiteFtsDir(p); markDshDirty('папка индексов'); }) }),
                  h(PathInput, { label: 'Путь к ripgrep (rg.exe, пусто = авто)', value: rgPath, placeholder: 'rg.exe', onChange: (v) => { setRgPath(v); markDshDirty('путь ripgrep'); }, onBrowse: () => pickFolder('Выберите папку с rg.exe', rgPath, (p) => { setRgPath(p); markDshDirty('путь ripgrep'); }) }),
                ),
              ),
            ),
          ),

          // 1C Platform (.hbk indicator-first) & BSL Analyzer + P1 sessionToggles
          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
            h(
              'div',
              { className: 'between' },
              h(
                'div',
                { className: 'row' },
                h('strong', null, 'Платформа 1С (авто):'),
                platforms.length > 0
                  ? h(Badge, { ok: true, label: `${platforms.map((p) => p.version).join(', ')} · справка .hbk (${(liteState.platform_help || []).length})` })
                  : h(Badge, { warn: true, label: 'Не обнаружена в Program Files\\1cv8' }),
              ),
              platforms.length > 0 && h(
                'details',
                null,
                h('summary', { className: 'muted' }, `Версии (${platforms.length}) и ручное управление .hbk`),
                h(
                  'table',
                  { style: { marginTop: 8 } },
                  h('thead', null, h('tr', null, h('th', null, 'Версия'), h('th', null, '.hbk'), h('th', null, 'Утилиты'), h('th', null, 'Справка onec_lite'))),
                  h(
                    'tbody',
                    null,
                    platforms.map((p) => {
                      const helpAdded = (liteState.platform_help || []).some((e) => e && String(e.path || '').toLowerCase() === String(p.path || '').toLowerCase());
                      const utils = [p.hasThickClient && '1cv8', p.hasIbcmd && 'ibcmd', p.hasIbsrv && 'ibsrv'].filter(Boolean).join(', ') || '—';
                      return h(
                        'tr',
                        { key: p.path },
                        h('td', { title: p.path }, p.version),
                        h('td', null, String(p.hbkCount || 0)),
                        h('td', { className: 'muted' }, utils),
                        h('td', null, h('button', {
                          className: 'mini',
                          disabled: loading || (!helpAdded && Number(p.hbkCount || 0) === 0),
                          onClick: () => callPost('/open-1c-kit/onec-lite/platform-help', { version: p.version, path: p.path, action: helpAdded ? 'remove' : 'add' }),
                        }, helpAdded ? '✓ Подключена (откл.)' : 'Подключить .hbk')),
                      );
                    }),
                  ),
                ),
              ),
            ),

            h(
              'div',
              { className: 'between', style: { paddingTop: 8, borderTop: '1px solid var(--okm-sub-border)' } },
              h(
                'div',
                { className: 'row' },
                h('strong', null, 'Анализатор BSL:'),
                h(Badge, {
                  ok: rustBslSessionOn && bslInstalled,
                  warn: rustBslSessionOn && !bslInstalled,
                  neutral: !rustBslSessionOn,
                  label: !rustBslSessionOn
                    ? 'Выкл. (до перезапуска)'
                    : (bslInstalled
                      ? (bslInfo.engine === 'bsl-analyzer' ? `Rust bsl-analyzer${bslInfo.version ? ` ${bslInfo.version}` : ''} (без Java)` : `BSL LS (${bslInfo.kind})`)
                      : 'Не загружен'),
                }),
                !bslInstalled && h('button', { className: 'primary mini', disabled: loading, onClick: () => callPost('/open-1c-kit/bsl-setup', { engine: bslEngine === 'bsl-ls' ? 'bsl-ls' : 'bsl-analyzer' }) }, 'Скачать BSL'),
                h('button', {
                  className: 'mini',
                  disabled: loading,
                  onClick: async () => {
                    const res = await callPost('/open-1c-kit/bsl/check', {}, { refresh: false, silentNotice: true });
                    setBslProbe(res);
                  },
                }, 'Проверить BSL'),
              ),
              h(
                'div',
                { className: 'row' },
                h(
                  'label',
                  {
                    className: 'check',
                    title: 'Временно отключает проверку BSL только до перезапуска DSH',
                  },
                  h('input', {
                    type: 'checkbox',
                    'data-testid': 'toggle-session-rust-bsl',
                    checked: rustBslSessionOn,
                    disabled: loading,
                    onChange: (e) => handleToggleSessionRustBsl(Boolean(e.target.checked)),
                  }),
                  h('span', { style: { opacity: rustBslSessionOn ? 1 : 0.7 } }, 'Проверка BSL в этой сессии'),
                ),
                h(
                  'select',
                  {
                    style: { width: 230 },
                    value: bslEngine,
                    onChange: (e) => { setBslEngine(e.target.value); markDshDirty('движок BSL'); },
                  },
                  h('option', { value: 'auto' }, 'Авто (Rust bsl-analyzer без Java)'),
                  h('option', { value: 'bsl-analyzer' }, 'Только Rust bsl-analyzer'),
                  h('option', { value: 'bsl-ls' }, 'Java BSL Language Server'),
                ),
              ),
            ),
            h(
              'details',
              null,
              h('summary', { className: 'muted' }, 'Путь к анализатору и память JVM (только для Java BSL LS)'),
              h(
                'div',
                { className: 'grid2', style: { marginTop: 8 } },
                h(PathInput, { label: 'Путь к анализатору (пусто = авто)', value: bslExe, placeholder: 'авто', onChange: (v) => { setBslExe(v); markDshDirty('путь анализатора BSL'); }, onBrowse: () => pickFolder('Выберите папку анализатора BSL', bslExe, (p) => { setBslExe(p); markDshDirty('путь анализатора BSL'); }) }),
                h('label', { className: 'field' }, 'Память JVM (МБ, 0 = авто 768 МБ; для Java BSL LS)', h('input', { type: 'number', value: bslHeapMb, onChange: (e) => { setBslHeapMb(Number(e.target.value)); markDshDirty('память JVM BSL LS'); } })),
              ),
            ),
            bslProbe && h('div', { className: `probe-box ${bslProbe.available ? 'ok' : 'warn'}` }, h('span', null, bslProbe.available ? `✓ Готов (${bslProbe.engine || 'bsl'} · ${bslProbe.version || bslProbe.path})${bslProbe.javaVersion ? ` · ${bslProbe.javaVersion}` : ''}` : `⚠ ${bslProbe.hint || bslProbe.error || 'Анализатор не найден'}`)),
          ),

          // Connected by fact table + tool badges + maintenance
          h(
            'div',
            { className: 'card' },
            h(
              'details',
              { open: diagExpanded || !mcpAllOk },
              h('summary', null, 'Подключено по факту (DSH + диагностика компонентов)'),
              h(
                'div',
                { style: { marginTop: 10, display: 'flex', flexDirection: 'column', gap: 10 } },
                h(
                  'table',
                  null,
                  h('thead', null, h('tr', null, h('th', null, 'Компонент'), h('th', null, 'Статус'), h('th', null, 'Режим'), h('th', null, 'Фактический путь / URL'))),
                  h(
                    'tbody',
                    null,
                    (status?.connected?.mcpServers || []).map((srv) => {
                      const isOptional = srv.name === 'onec_stand' && srv.status === 'not_configured';
                      const stLabel = srv.status === 'ready' ? 'Подключён' : srv.status === 'missing_bin' ? 'Бинарник не найден' : isOptional ? 'Опционально' : 'Не подключён';
                      return h(
                        'tr',
                        { key: srv.name },
                        h('td', null, h('strong', null, srv.name)),
                        h('td', null, h(Badge, { ok: srv.status === 'ready', warn: srv.status !== 'ready' && !isOptional, neutral: isOptional, label: stLabel })),
                        h('td', null, srv.transport === 'streamable-http' ? 'HTTP' : 'Локальный'),
                        h('td', { className: 'muted mono', style: { wordBreak: 'break-all' } }, srv.transport === 'streamable-http' ? (srv.url || '-') : (srv.resolvedCommand || srv.command || '-')),
                      );
                    }),
                    h(
                      'tr',
                      null,
                      h('td', null, h('strong', null, 'Анализатор BSL')),
                      h('td', null, h(Badge, { ok: bslInstalled, warn: !bslInstalled, label: bslInstalled ? 'Установлен' : 'Не загружен' })),
                      h('td', null, bslInfo.engine === 'bsl-analyzer' ? 'native (Rust)' : (bslInfo.kind || '—')),
                      h('td', { className: 'muted mono', style: { wordBreak: 'break-all' } }, bslInfo.path || 'Нажмите «Скачать BSL»'),
                    ),
                    h(
                      'tr',
                      null,
                      h('td', null, h('strong', null, 'Роли и скиллы в DSH')),
                      h('td', null, h(Badge, { ok: Boolean(status?.connected?.cordisPatchExists && (status?.connected?.installedSkillsCount || 0) > 0), warn: true, label: `Скиллов: ${status?.connected?.installedSkillsCount || 0}` })),
                      h('td', null, roleTitles || '—'),
                      h('td', { className: 'muted mono', style: { wordBreak: 'break-all' } }, status?.connected?.cordisPatchPath || '—'),
                    ),
                  ),
                ),
                h(
                  'div',
                  { className: 'row' },
                  ['uv', 'git', 'rg', ...(bslInfo.requiresJava ? ['java'] : []), 'onec-lite', 'onec-bsl-mcp', 'onec-stand-mcp', 'platform_hbk'].map((k) => h(Badge, { key: k, ok: Boolean(tools[k]?.ok), warn: !tools[k]?.ok, label: k })),
                  h(Badge, { ok: Boolean(dshInfo.profilePatched), warn: !dshInfo.profilePatched, label: 'Профиль DSH' }),
                  h(Badge, { ok: Boolean(dshInfo.pluginInstalled), warn: !dshInfo.pluginInstalled, label: 'DSH UI plugin' }),
                ),
                h(
                  'div',
                  { className: 'between', style: { paddingTop: 8, borderTop: '1px solid var(--okm-sub-border)' } },
                  h('span', { className: 'muted' }, 'Точечная переустановка компонентов:'),
                  h(
                    'div',
                    { className: 'row' },
                    h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/mcp-setup') }, 'Переустановить MCP (uv)'),
                    h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/bsl-setup', { engine: 'bsl-analyzer' }) }, 'Скачать BSL (Rust)'),
                    h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/bsl-setup', { engine: 'bsl-ls' }) }, 'Скачать BSL LS (Java)'),
                    h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/rg-setup') }, 'Скачать rg.exe'),
                  ),
                ),
              ),
            ),
          ),

          // Guards, Scope Isolation, Dynamic Rules Catalog & conf.cfg
          (() => {
            const toggleGuard = async (key, checked) => {
              const next = { ...guards, [key]: Boolean(checked) };
              setGuards(next);
              await callPost('/open-1c-kit/guards/save', { guards: next }, { refresh: false });
            };
            const baseCount = ['bomCrlf', 'searchGuard', 'postCompactRestore', 'toolLoopGuard', 'supportGuard'].filter((k) => guards[k]).length;
            const rulesTitle = dynamicRulesCatalog
              ? `Встроенные: ${(dynamicRulesCatalog.builtinIds || []).join(', ') || '—'}\nКаталоги проекта: ${(dynamicRulesCatalog.customDirs || []).join(', ') || '—'}`
              : 'Динамические правила по касанию';
            return h(
              'div',
              { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
              h(
                'div',
                { className: 'between' },
                h(
                  'div',
                  { className: 'row' },
                  h('h2', null, 'Защиты 1С, изоляция контекста и модули'),
                  h(Badge, { ok: baseCount === 5, warn: baseCount < 5, label: `${baseCount}/5 базовых защит 1С` }),
                  dynamicRulesCatalog && h(Badge, {
                    info: true,
                    testId: 'dynamic-rules-badge',
                    title: rulesTitle,
                    label: `${dynamicRulesCatalog.builtinCount || 0} встроенных + ${dynamicRulesCatalog.customCount || 0} правил проекта`,
                  }),
                ),
                h(
                  'div',
                  { className: 'row' },
                  h('span', { className: 'muted' }, 'Режим 1С:'),
                  h(
                    'select',
                    {
                      'data-testid': 'select-onec-context-mode',
                      style: { width: 190 },
                      value: scopeMode,
                      disabled: loading,
                      onChange: (e) => handleScopeModeChange(e.target.value),
                    },
                    h('option', { value: 'auto' }, 'Авто (по папке / пресету)'),
                    h('option', { value: 'always' }, 'Всегда 1С'),
                    h('option', { value: 'preset_only' }, 'Только пресеты 1С'),
                    h('option', { value: 'off' }, 'Выкл (не-1С режим)'),
                  ),
                ),
              ),
              h(
                'div',
                { className: 'row', style: { gap: 14 } },
                h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.rejectInvalidBsl), onChange: (e) => toggleGuard('rejectInvalidBsl', e.target.checked) }), 'Пре-райт проверка BSL (rejectInvalidBsl)'),
                h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.piiFilterEnabled), onChange: (e) => toggleGuard('piiFilterEnabled', e.target.checked) }), 'Локальный фильтр РФ ПДн (/pii, opt-in)'),
                h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.crRepoEnabled), onChange: (e) => toggleGuard('crRepoEnabled', e.target.checked) }), 'Хранилище конфигураций 1С (CR Server, opt-in)'),
              ),
              h(
                'details',
                null,
                h('summary', { className: 'muted', style: { cursor: 'pointer' } }, 'Тонкая настройка базовых защит, динамических правил и conf.cfg'),
                h(
                  'div',
                  { style: { marginTop: 8, display: 'flex', flexDirection: 'column', gap: 10 } },
                  h(
                    'div',
                    { className: 'row', style: { gap: 12 } },
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.bomCrlf), onChange: (e) => toggleGuard('bomCrlf', e.target.checked) }), 'UTF-8 BOM + CRLF'),
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.searchGuard), onChange: (e) => toggleGuard('searchGuard', e.target.checked) }), 'Search Guard (>10k файлов)'),
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.postCompactRestore), onChange: (e) => toggleGuard('postCompactRestore', e.target.checked) }), 'Post-Compact Restore'),
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.toolLoopGuard), onChange: (e) => toggleGuard('toolLoopGuard', e.target.checked) }), 'Tool Loop 3-strike'),
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.supportGuard), onChange: (e) => toggleGuard('supportGuard', e.target.checked) }), 'Support Guard (поставщик)'),
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.dynamicRules), onChange: (e) => toggleGuard('dynamicRules', e.target.checked) }), 'Динамические правила по касанию'),
                  ),
                  h(
                    'div',
                    { className: 'subcard', style: { display: 'flex', flexDirection: 'column', gap: 6 } },
                    h(
                      'div',
                      { className: 'between' },
                      h('strong', null, 'DisableUnsafeActionProtection (conf.cfg, только dev/test)'),
                      unsafeProt && h(Badge, { ok: Boolean(unsafeProt.activeRegex), neutral: !unsafeProt.activeRegex, label: unsafeProt.activeRegex ? 'Настроен' : 'Не задан' }),
                    ),
                    h(
                      'div',
                      { className: 'row' },
                      h('input', {
                        style: { flex: 1 },
                        className: 'mono',
                        placeholder: '.*(dev|test|sandbox).*',
                        value: confCfgRegex,
                        onChange: (e) => setConfCfgRegex(e.target.value),
                      }),
                      h('button', {
                        type: 'button',
                        className: 'mini primary',
                        disabled: loading || !confCfgRegex.trim(),
                        onClick: () => callPost('/open-1c-kit/conf-cfg', { enabled: true, regex: confCfgRegex.trim() }, { refresh: false }),
                      }, 'Сохранить regex'),
                      unsafeProt?.activeRegex && h('button', {
                        type: 'button',
                        className: 'mini danger',
                        disabled: loading,
                        onClick: () => callPost('/open-1c-kit/conf-cfg', { enabled: false }, { refresh: false }),
                      }, 'Сбросить'),
                    ),
                    unsafeProt?.confPath && h('div', { className: 'muted mono trunc' }, `Файл: ${unsafeProt.confPath}`),
                  ),
                ),
              ),
            );
          })(),

          // Unified Scheduler
          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
            h(
              'div',
              { className: 'between' },
              h('div', { className: 'row' }, h('h2', null, 'Фоновый демон автосинхронизации'), schedDirty && h(Badge, { warn: true, label: 'Есть несохранённые правки' })),
              status?.schedule?.lastRunAt && h('span', { className: 'muted' }, `Последний запуск: ${status.schedule.lastRunAt}`),
            ),
            h(
              'div',
              { className: 'row' },
              h(
                'select',
                { style: { width: 175 }, value: String(schedMinutes), onChange: (e) => { setSchedMinutes(Number(e.target.value)); setSchedDirty(true); } },
                h('option', { value: '0' }, 'Период: Выкл'),
                h('option', { value: '30' }, 'Каждые 30 мин'),
                h('option', { value: '60' }, 'Каждый час'),
                h('option', { value: '240' }, 'Каждые 4 часа'),
                h('option', { value: '1440' }, 'Раз в сутки'),
              ),
              h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: schedPullProjects, onChange: (e) => { setSchedPullProjects(e.target.checked); setSchedDirty(true); } }), 'Git pull проектов 1С'),
              h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: schedReindex, onChange: (e) => { setSchedReindex(e.target.checked); setSchedDirty(true); } }), 'Переиндексация поиска'),
              h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: schedPullRules, onChange: (e) => { setSchedPullRules(e.target.checked); setSchedDirty(true); } }), 'Правила команды и проектов'),
              h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: schedPullRepos, onChange: (e) => { setSchedPullRepos(e.target.checked); setSchedDirty(true); } }), 'Обновлять комплект'),
            ),
            h(
              'div',
              { className: 'between' },
              h(
                'div',
                { className: 'row' },
                h('button', {
                  className: 'primary mini',
                  disabled: loading,
                  onClick: async () => {
                    const res = await callPost('/open-1c-kit/schedule', {
                      intervalMinutes: schedMinutes,
                      autoPullProjects: schedPullProjects,
                      autoPullRepos: schedPullRepos,
                      autoPullProjectRules: schedPullRules,
                      autoReindexOnecLite: schedReindex,
                    });
                    if (res?.ok) setSchedDirty(false);
                  },
                }, 'Сохранить расписание'),
                h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/schedule', { runNow: true }) }, 'Запустить сейчас'),
              ),
              h('span', { className: 'muted' }, wsEntries.some(([, w]) => Boolean(w?.repo)) ? `С Git: ${wsEntries.filter(([, w]) => Boolean(w?.repo)).map(([n]) => n).join(', ')}` : 'Проекты с Git не заданы'),
            ),
          ),

          // Disk, orphan prune & repositories
          h(
            'div',
            { className: 'card grid2' },
            h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 8 } },
              disk && h('div', null, h('div', { className: 'between muted' }, h('span', null, `Диск индексов (${disk.path})`), h('span', null, `свободно ${disk.freeGb} из ${disk.totalGb} ГБ`)), h('div', { className: 'bar-track', style: { marginTop: 4 } }, h('div', { className: 'bar-fill', style: { width: `${diskPct}%` } }))),
              orphanIndexes.count > 0
                ? h('div', { className: 'probe-box warn' }, h('span', null, `Сиротских индексов: ${orphanIndexes.count} (${orphanIndexes.sizeMb} МБ)`), h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/fts/prune') }, 'Очистить'))
                : h('div', { className: 'muted' }, '✓ Сиротских индексов нет'),
              h('details', null, h('summary', { className: 'muted' }, 'Папка установки обвязки'), h('div', { style: { marginTop: 6 } }, h(PathInput, { label: 'Пусто = ~/.onec-ai', value: installBaseDir, placeholder: '~/.onec-ai', onChange: (v) => { setInstallBaseDir(v); markDshDirty('папка установки'); }, onBrowse: () => pickFolder('Выберите папку установки', installBaseDir, (p) => { setInstallBaseDir(p); markDshDirty('папка установки'); }) }))),
            ),
            h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 6 } },
              h(
                'div',
                { className: 'between' },
                h('strong', null, 'Репозитории комплекта'),
                h(
                  'div',
                  { className: 'row' },
                  h('button', { className: 'mini', disabled: loading, onClick: () => fetchStatus(true, false) }, 'Проверить обновления'),
                  h('button', { className: 'mini', disabled: loading, onClick: () => callPost('/open-1c-kit/update', { projectRoot, roles: selectedRoles, globalSkills: true }) }, 'Обновить всё'),
                ),
              ),
              ['open_1c_ai_kit', 'onec_lite', 'cc_1c_skills'].map((rk) => {
                const r = repos[rk] || {};
                const sha = r.sha ? r.sha.slice(0, 7) : '—';
                const behind = typeof r.behind === 'number' && r.behind > 0 ? ` · отстаёт на ${r.behind}` : '';
                return h('div', { key: rk, className: 'subcard between', style: { padding: '6px 10px' } }, h('strong', null, rk), h('span', { className: 'muted mono' }, `${r.exists ? 'OK' : 'нет'} · ${r.branch || '-'} @ ${sha}${behind}`));
              }),
            ),
          ),
        );
      }

      function renderDrawer() {
        if (!drawer) return null;
        const { kind, payload } = drawer;
        let title = '';
        let subtitle = '';
        let body = null;
        let footer = null;

        const updateDraft = (patch) => {
          setDrawerDraft((prev) => ({ ...prev, ...patch }));
          setDrawerDirty(true);
        };

        if (kind === 'project') {
          const canSave = Boolean(drawerDraft.name?.trim() && (drawerDraft.root?.trim() || drawerDraft.repo?.trim()));
          title = payload ? `Проект 1С: ${payload}` : 'Новый проект 1С';
          subtitle = 'Выгрузка XML/EDT, рабочий каталог DSH, CFE и Git';
          body = h(
            React.Fragment,
            null,
            h('label', { className: 'field' }, 'Имя проекта (латиница / цифры / _)', h('input', { value: drawerDraft.name || '', placeholder: 'ut_main', onChange: (e) => updateDraft({ name: e.target.value }) })),
            h(PathInput, {
              label: 'Папка выгрузки XML / EDT (Configuration.xml)',
              value: drawerDraft.root || '',
              placeholder: 'C:\\Projects\\ut11\\cf',
              onChange: (v) => updateDraft({ root: v }),
              onBrowse: () => pickFolder('Выберите каталог выгрузки 1С', drawerDraft.root, (p) => updateDraft({ root: p })),
              actionLabel: 'Найти CFE',
              onAction: async () => {
                const res = await callPost('/open-1c-kit/workspace/discover-ext', { root: drawerDraft.root }, { refresh: false });
                if (res?.extensions) updateDraft({ extRoots: res.extensions.join('\n') });
              },
            }),
            h(PathInput, {
              label: 'Рабочий каталог проекта для DSH (AGENTS.md, .v8-project.json)',
              value: drawerDraft.projectRoot || '',
              placeholder: 'Авто (корень Git или папка выгрузки)',
              onChange: (v) => updateDraft({ projectRoot: v }),
              onBrowse: () => pickFolder('Выберите рабочий каталог проекта', drawerDraft.projectRoot, (p) => updateDraft({ projectRoot: p })),
            }),
            h('label', { className: 'field' }, 'Расширения CFE (по одному пути в строке)', h('textarea', { rows: 2, className: 'mono', value: drawerDraft.extRoots || '', onChange: (e) => updateDraft({ extRoots: e.target.value }) })),
            h(PathInput, {
              label: 'Git-репозиторий проекта 1С (URL или локальный каталог)',
              value: drawerDraft.repo || '',
              placeholder: 'https://git.example.org/1c/ut.git',
              onChange: (v) => updateDraft({ repo: v }),
              onBrowse: () => pickFolder('Выберите локальный Git-репозиторий', drawerDraft.repo, (p) => updateDraft({ repo: p })),
            }),
            h(
              'div',
              { className: 'grid2' },
              h('label', { className: 'field' }, 'Ветка Git', h('input', { value: drawerDraft.branch || 'main', onChange: (e) => updateDraft({ branch: e.target.value }) })),
              h('label', { className: 'field' }, 'Обновление при старте', h('select', { value: drawerDraft.updateOnStart || 'off', onChange: (e) => updateDraft({ updateOnStart: e.target.value }) }, h('option', { value: 'off' }, 'Выкл'), h('option', { value: 'fetch' }, 'fetch'), h('option', { value: 'pull' }, 'pull'))),
            ),
            h('details', { className: 'subcard' }, h('summary', null, 'Дополнительно (корни БСП)'), h('textarea', { rows: 2, style: { marginTop: 6 }, className: 'mono', value: drawerDraft.bspRoots || '', onChange: (e) => updateDraft({ bspRoots: e.target.value }) })),
          );
          footer = h(
            React.Fragment,
            null,
            h('button', { onClick: requestCloseDrawer }, 'Отмена'),
            h('button', {
              className: 'primary',
              disabled: loading || !canSave,
              onClick: async () => {
                const res = await callPost('/open-1c-kit/workspace/save', {
                  name: drawerDraft.name,
                  previousName: payload || '',
                  projectRoot: drawerDraft.projectRoot || '',
                  fts_dir: oneCLiteFtsDir,
                  rg_path: rgPath,
                  config: {
                    root: drawerDraft.root,
                    ext_roots: (drawerDraft.extRoots || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
                    bsp_roots: (drawerDraft.bspRoots || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
                    repo: drawerDraft.repo,
                    branch: drawerDraft.branch,
                    update_on_start: drawerDraft.updateOnStart,
                  },
                });
                if (res?.ok && res?.workspace) {
                  setViewScope(res.workspace);
                  forceCloseDrawer();
                }
              },
            }, payload ? 'Сохранить проект' : 'Добавить проект'),
          );
        } else if (kind === 'stand') {
          const prodAlert = isProdTarget(drawerDraft.server) || isProdTarget(drawerDraft.ref) || isProdTarget(drawerDraft.url) || isProdTarget(drawerDraft.filePath);
          const canSave = !prodAlert && Boolean(drawerDraft.id?.trim() && (drawerDraft.kind === 'file' ? drawerDraft.filePath?.trim() : drawerDraft.kind === 'server' ? (drawerDraft.server?.trim() && drawerDraft.ref?.trim()) : drawerDraft.url?.trim()));
          title = payload ? `База / стенд: ${payload}` : 'Новая база 1С / стенд';
          subtitle = 'Подключение, авторизация без секретов в JSON и защита от прода';
          body = h(
            React.Fragment,
            null,
            h(
              'div',
              { className: 'seg', style: { width: '100%' } },
              [['file', 'Файловая'], ['server', 'Сервер 1С'], ['http', 'HTTP stand-exec']].map(([k, lbl]) =>
                h('button', { key: k, style: { flex: 1 }, className: drawerDraft.kind === k ? 'active' : '', onClick: () => { updateDraft({ kind: k }); setDrawerProbe(null); } }, lbl),
              ),
            ),
            prodAlert && h('div', { className: 'probe-box err' }, h('span', null, '⚠ Red Guardrail: указанные параметры похожи на рабочий (prod) контур! Подключать прод как стенд для агента запрещено.')),
            h(
              'div',
              { className: 'grid2' },
              h('label', { className: 'field' }, 'Имя базы / стенда (id)', h('input', { value: drawerDraft.id || '', placeholder: 'ut_dev', onChange: (e) => updateDraft({ id: e.target.value }) })),
              h('label', { className: 'field' }, 'Контур (прод запрещён)', h('select', { value: drawerDraft.role || 'dev', onChange: (e) => updateDraft({ role: e.target.value }) }, h('option', { value: 'dev' }, 'dev (разработка)'), h('option', { value: 'test' }, 'test (тест)'))),
            ),
            h(
              'label',
              { className: 'field' },
              'Привязанный проект 1С',
              h('select', { value: drawerDraft.workspace || '', onChange: (e) => updateDraft({ workspace: e.target.value }) }, h('option', { value: '' }, '— Не привязан (общий) —'), wsEntries.map(([wn]) => h('option', { key: wn, value: wn }, wn))),
            ),
            drawerDraft.kind === 'file' && h(PathInput, {
              label: 'Каталог файловой базы 1С (1Cv8.1CD)',
              value: drawerDraft.filePath || '',
              placeholder: 'C:\\1C_Bases\\ut_dev',
              onChange: (v) => updateDraft({ filePath: v }),
              onBrowse: () => pickFolder('Выберите каталог файловой базы 1С', drawerDraft.filePath, (p) => updateDraft({ filePath: p })),
              actionLabel: 'Проверить базу',
              onAction: async () => {
                const res = await callPost('/open-1c-kit/stand/ping', { kind: 'file', file_path: drawerDraft.filePath, url: drawerDraft.url }, { refresh: false, silentNotice: true });
                setDrawerProbe(res);
              },
            }),
            drawerDraft.kind === 'server' && h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: 6 } },
              h(
                'div',
                { className: 'grid2' },
                h('label', { className: 'field' }, 'Сервер / кластер 1С (Srvr)', h('input', { value: drawerDraft.server || '', placeholder: '1c-app-01', onChange: (e) => updateDraft({ server: e.target.value }) })),
                h('label', { className: 'field' }, 'Имя ИБ на сервере (Ref)', h('input', { value: drawerDraft.ref || '', placeholder: 'ut_dev', onChange: (e) => updateDraft({ ref: e.target.value }) })),
              ),
              h('button', {
                className: 'mini',
                style: { alignSelf: 'flex-start' },
                disabled: loading || !drawerDraft.server || !drawerDraft.ref,
                onClick: async () => {
                  const res = await callPost('/open-1c-kit/stand/ping', { kind: 'server', server: drawerDraft.server, ref: drawerDraft.ref, url: drawerDraft.url }, { refresh: false, silentNotice: true });
                  setDrawerProbe(res);
                },
              }, 'Проверить параметры'),
            ),
            drawerDraft.kind === 'http' && h(
              'label',
              { className: 'field' },
              'Базовый URL HTTP-сервиса stand-exec.cfe',
              h(
                'div',
                { className: 'row' },
                h('input', { style: { flex: 1 }, className: 'mono', value: drawerDraft.url || '', placeholder: 'http://localhost:8081/ut_dev', onChange: (e) => updateDraft({ url: e.target.value }) }),
                h('button', {
                  className: 'mini',
                  disabled: loading || !drawerDraft.url,
                  onClick: async () => {
                    const res = await callPost('/open-1c-kit/stand/ping', { kind: 'http', url: drawerDraft.url, user: drawerDraft.user, password_env: drawerDraft.passwordEnv }, { refresh: false, silentNotice: true });
                    setDrawerProbe(res);
                  },
                }, 'Проверить'),
              ),
            ),
            h(
              'div',
              { className: 'subcard', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
              h('strong', null, 'Авторизация 1С и платформа'),
              drawerDraft.kind === 'server' && h(
                'div',
                { className: 'row' },
                h('button', { type: 'button', className: `mini ${(drawerDraft.authMode || 'user') === 'user' ? 'primary' : ''}`, onClick: () => updateDraft({ authMode: 'user' }) }, 'Пользователь 1С (/N)'),
                h('button', { type: 'button', className: `mini ${drawerDraft.authMode === 'windows' ? 'primary' : ''}`, onClick: () => updateDraft({ authMode: 'windows' }) }, 'Доменная Windows (/WA+)'),
              ),
              (drawerDraft.kind !== 'server' || drawerDraft.authMode !== 'windows') && h(
                'div',
                { className: 'grid2' },
                h('label', { className: 'field' }, 'Пользователь 1С (опц.)', h('input', { value: drawerDraft.user || '', placeholder: 'Администратор', onChange: (e) => updateDraft({ user: e.target.value }) })),
                h('label', { className: 'field' }, 'Переменная пароля (env, опц.)', h('input', { className: 'mono', value: drawerDraft.passwordEnv || '', placeholder: 'ONEC_STAND_PASSWORD', onChange: (e) => updateDraft({ passwordEnv: e.target.value }) })),
              ),
              drawerDraft.kind !== 'http' && h(
                'label',
                { className: 'field' },
                'Платформа 1С (опц.)',
                h('select', { value: drawerDraft.platform || '', onChange: (e) => updateDraft({ platform: e.target.value }) }, h('option', { value: '' }, platforms[0] ? `Авто (${platforms[0].version})` : 'Авто'), platforms.map((p) => h('option', { key: p.version, value: p.version }, p.version))),
              ),
            ),
            drawerDraft.kind === 'http'
              ? h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(drawerDraft.allowWrite), onChange: (e) => updateDraft({ allowWrite: e.target.checked }) }), 'Разрешить запись (иначе rollback)')
              : h(
                  'details',
                  { open: Boolean(drawerDraft.url), className: 'subcard' },
                  h('summary', null, 'HTTP-публикация stand-exec.cfe (опц., для stand_query / stand_exec_bsl)'),
                  h(
                    'div',
                    { style: { marginTop: 8, display: 'flex', flexDirection: 'column', gap: 8 } },
                    h('label', { className: 'field' }, 'Базовый URL публикации (без /hs/stand-exec)', h('input', { className: 'mono', value: drawerDraft.url || '', placeholder: 'http://localhost:8081/ut_dev', onChange: (e) => updateDraft({ url: e.target.value }) })),
                    h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(drawerDraft.allowWrite), onChange: (e) => updateDraft({ allowWrite: e.target.checked }) }), 'Разрешить запись (commit; по умолчанию rollback)'),
                  ),
                ),
            drawerDraft.allowWrite && h(
              'div',
              { className: 'banner err', style: { flexDirection: 'column', alignItems: 'flex-start', gap: 4 } },
              h('strong', null, '⚠ Опасный режим: запись в базу 1С (commit) включена'),
              h('span', null, 'Агент сможет изменять данные в этом стенде через stand_exec_bsl без отката транзакции. Убедитесь, что это не продуктивная база.'),
            ),
            drawerProbe && h('div', { className: `probe-box ${drawerProbe.ok ? 'ok' : 'err'}` }, h('span', null, drawerProbe.ok ? `✓ ${drawerProbe.message || drawerProbe.filePath || `HTTP ${drawerProbe.status}`}` : `Ошибка: ${drawerProbe.error || 'недоступно'}`)),
          );
          footer = h(
            React.Fragment,
            null,
            h('button', { onClick: requestCloseDrawer }, 'Отмена'),
            h('button', {
              className: 'primary',
              disabled: loading || !canSave,
              onClick: async () => {
                const res = await callPost('/open-1c-kit/stand/save', {
                  id: drawerDraft.id,
                  previousId: payload || '',
                  kind: drawerDraft.kind,
                  file_path: drawerDraft.filePath,
                  server: drawerDraft.server,
                  ref: drawerDraft.ref,
                  platform: drawerDraft.kind === 'http' ? '' : drawerDraft.platform,
                  url: drawerDraft.url,
                  role: drawerDraft.role,
                  workspace: drawerDraft.workspace,
                  auth_mode: drawerDraft.kind === 'server' ? (drawerDraft.authMode || 'user') : 'user',
                  user: drawerDraft.user,
                  password_env: drawerDraft.passwordEnv,
                  allow_write: Boolean(drawerDraft.allowWrite),
                  projectRoot,
                  setDefault: Object.keys(standsMap).length === 0,
                });
                if (res?.ok) forceCloseDrawer();
              },
            }, payload ? 'Сохранить стенд' : 'Добавить стенд'),
          );
        } else if (kind === 'cr-profile') {
          const prodAlert = isProdTarget(drawerDraft.repoHost) || isProdTarget(drawerDraft.repoName) || isProdTarget(drawerDraft.ibServer) || isProdTarget(drawerDraft.ibRef) || isProdTarget(drawerDraft.devBaseServer) || isProdTarget(drawerDraft.devBaseRef);
          const canSave = !prodAlert && Boolean((drawerDraft.name || drawerDraft.id || '').trim() && (drawerDraft.repoHost || '').trim() && (drawerDraft.repoName || '').trim());
          const cfeBindings = Array.isArray(drawerDraft.cfeBindings) ? drawerDraft.cfeBindings : [];
          const slots = Array.isArray(drawerDraft.slots) ? drawerDraft.slots : [];
          title = payload ? `Редактирование профиля ХР: ${drawerDraft.name || payload}` : 'Новый профиль Хранилища 1С (CR)';
          subtitle = 'Двухбазовая песочница: База А (ХР) ↔ Git XML ↔ База Б (ibcmd). Пароли только через env.';
          body = h(
            React.Fragment,
            null,
            prodAlert && h('div', { className: 'probe-box err' }, h('span', null, '⚠ Red Guardrail: указанные реквизиты похожи на продуктивный контур!')),
            h(
              'div',
              { className: 'grid2' },
              h('label', { className: 'field' }, 'Название профиля', h('input', { value: drawerDraft.name || '', placeholder: 'УТ 11 — Разработка', onChange: (e) => updateDraft({ name: e.target.value }) })),
              h('label', { className: 'field' }, 'ID профиля (латиница)', h('input', { className: 'mono', value: drawerDraft.id || '', placeholder: 'cr-ut-dev', onChange: (e) => updateDraft({ id: e.target.value }) })),
            ),
            h(
              'div',
              { className: 'grid3' },
              h('label', { className: 'field' }, 'Сервер ХР (host)', h('input', { className: 'mono', value: drawerDraft.repoHost || '', placeholder: 'cr-server.local', onChange: (e) => updateDraft({ repoHost: e.target.value }) })),
              h('label', { className: 'field' }, 'Порт ХР', h('input', { type: 'number', value: drawerDraft.repoPort || 1542, onChange: (e) => updateDraft({ repoPort: Number(e.target.value || 1542) }) })),
              h('label', { className: 'field' }, 'Имя хранилища', h('input', { className: 'mono', value: drawerDraft.repoName || '', placeholder: 'UT_Dev', onChange: (e) => updateDraft({ repoName: e.target.value }) })),
            ),
            h(
              'div',
              { className: 'grid3' },
              h('label', { className: 'field' }, 'Пользователь ХР', h('input', { value: drawerDraft.repoUser || '', placeholder: 'developer', onChange: (e) => updateDraft({ repoUser: e.target.value }) })),
              h('label', { className: 'field' }, 'Env пароля ХР', h('input', { className: 'mono', value: drawerDraft.repoPasswordEnv || '', placeholder: 'ONEC_CR_REPO_PASSWORD', onChange: (e) => updateDraft({ repoPasswordEnv: e.target.value }) })),
              h(
                'label',
                { className: 'field' },
                'Политика захвата',
                h(
                  'select',
                  { value: drawerDraft.lockPolicy || 'early', onChange: (e) => updateDraft({ lockPolicy: e.target.value }) },
                  h('option', { value: 'early' }, 'Ранний захват (early)'),
                  h('option', { value: 'check_then_lock' }, 'Проверка → захват'),
                  h('option', { value: 'late' }, 'Поздний захват (late)'),
                ),
              ),
            ),
            h(PathInput, {
              label: 'Локальная Git XML-песочница (workspaceDir)',
              value: drawerDraft.workspaceDir || '',
              placeholder: 'C:\\Work\\1C\\UT_Dev\\src',
              onChange: (v) => updateDraft({ workspaceDir: v }),
              onBrowse: () => pickFolder('Выберите папку Git XML-песочницы', drawerDraft.workspaceDir, (p) => updateDraft({ workspaceDir: p })),
            }),
            h(
              'div',
              { className: 'subcard', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
              h('strong', null, 'База А (привязана к Хранилищу, только чтение для синхронизации)'),
              h(
                'div',
                { className: 'grid2' },
                h(
                  'label',
                  { className: 'field' },
                  'Стенд из реестра (опц.)',
                  h('select', { value: drawerDraft.standId || '', onChange: (e) => updateDraft({ standId: e.target.value }) }, h('option', { value: '' }, '— Задать вручную —'), Object.keys(standsMap).map((sid) => h('option', { key: sid, value: sid }, sid))),
                ),
                h(
                  'label',
                  { className: 'field' },
                  'Авторизация Базы А',
                  h('select', { value: drawerDraft.ibAuthMode || 'none', onChange: (e) => updateDraft({ ibAuthMode: e.target.value }) }, h('option', { value: 'none' }, 'Без авторизации'), h('option', { value: 'windows' }, 'Доменная ОС (/WA+)'), h('option', { value: 'user' }, 'Логин и пароль 1С (/N /P)')),
                ),
              ),
              !drawerDraft.standId && h(
                'div',
                { className: 'grid3' },
                h('label', { className: 'field' }, 'Файловый путь (или пусто)', h('input', { className: 'mono', value: drawerDraft.ibFilePath || '', placeholder: 'C:\\1C_Bases\\ut_cr_a', onChange: (e) => updateDraft({ ibFilePath: e.target.value }) })),
                h('label', { className: 'field' }, 'Сервер 1С', h('input', { className: 'mono', value: drawerDraft.ibServer || '', placeholder: '1c-dev-app', onChange: (e) => updateDraft({ ibServer: e.target.value }) })),
                h('label', { className: 'field' }, 'Имя ИБ (Ref)', h('input', { className: 'mono', value: drawerDraft.ibRef || '', placeholder: 'ut_cr_a', onChange: (e) => updateDraft({ ibRef: e.target.value }) })),
              ),
              drawerDraft.ibAuthMode === 'user' && h(
                'div',
                { className: 'grid2' },
                h('label', { className: 'field' }, 'Пользователь Базы А', h('input', { value: drawerDraft.ibUser || '', placeholder: 'Администратор', onChange: (e) => updateDraft({ ibUser: e.target.value }) })),
                h('label', { className: 'field' }, 'Env пароля Базы А', h('input', { className: 'mono', value: drawerDraft.ibPasswordEnv || '', placeholder: 'ONEC_CR_BASE_A_PASSWORD', onChange: (e) => updateDraft({ ibPasswordEnv: e.target.value }) })),
              ),
            ),
            h(
              'div',
              { className: 'subcard', style: { display: 'flex', flexDirection: 'column', gap: 8 } },
              h('strong', null, 'База Б (локальная dev-песочница ibcmd / 1cv8)'),
              h(
                'div',
                { className: 'grid3' },
                h(
                  'label',
                  { className: 'field' },
                  'Тип Базы Б',
                  h('select', { value: drawerDraft.devBaseKind || 'file', onChange: (e) => updateDraft({ devBaseKind: e.target.value }) }, h('option', { value: 'file' }, 'Файловая'), h('option', { value: 'server' }, 'Сервер 1С')),
                ),
                h(
                  'label',
                  { className: 'field' },
                  'Стенд из реестра (опц.)',
                  h('select', { value: drawerDraft.devBaseStandId || '', onChange: (e) => updateDraft({ devBaseStandId: e.target.value }) }, h('option', { value: '' }, '— Задать вручную —'), Object.keys(standsMap).map((sid) => h('option', { key: sid, value: sid }, sid))),
                ),
                h(
                  'label',
                  { className: 'field' },
                  'Авторизация Базы Б',
                  h('select', { value: drawerDraft.devBaseAuthMode || 'none', onChange: (e) => updateDraft({ devBaseAuthMode: e.target.value }) }, h('option', { value: 'none' }, 'Без авторизации'), h('option', { value: 'windows' }, 'Доменная ОС (/WA+)'), h('option', { value: 'user' }, 'Логин и пароль 1С (/N /P)')),
                ),
              ),
              !drawerDraft.devBaseStandId && (drawerDraft.devBaseKind === 'server'
                ? h(
                    'div',
                    { className: 'grid2' },
                    h('label', { className: 'field' }, 'Сервер Базы Б', h('input', { className: 'mono', value: drawerDraft.devBaseServer || '', placeholder: '1c-dev-app', onChange: (e) => updateDraft({ devBaseServer: e.target.value }) })),
                    h('label', { className: 'field' }, 'Имя ИБ (Ref)', h('input', { className: 'mono', value: drawerDraft.devBaseRef || '', placeholder: 'ut_sandbox_b', onChange: (e) => updateDraft({ devBaseRef: e.target.value }) })),
                  )
                : h(PathInput, {
                    label: 'Папка файловой Базы Б',
                    value: drawerDraft.devBasePath || '',
                    placeholder: 'C:\\1C_Bases\\ut_sandbox_b',
                    onChange: (v) => updateDraft({ devBasePath: v }),
                    onBrowse: () => pickFolder('Выберите папку файловой Базы Б', drawerDraft.devBasePath, (p) => updateDraft({ devBasePath: p })),
                  })),
              drawerDraft.devBaseAuthMode === 'user' && h(
                'div',
                { className: 'grid2' },
                h('label', { className: 'field' }, 'Пользователь Базы Б', h('input', { value: drawerDraft.devBaseUser || '', placeholder: 'ibcmd_dsh', onChange: (e) => updateDraft({ devBaseUser: e.target.value }) })),
                h('label', { className: 'field' }, 'Env пароля Базы Б', h('input', { className: 'mono', value: drawerDraft.devBasePasswordEnv || '', placeholder: 'ONEC_CR_BASE_B_PASSWORD', onChange: (e) => updateDraft({ devBasePasswordEnv: e.target.value }) })),
              ),
            ),
            h(
              'details',
              { open: cfeBindings.length > 0, className: 'subcard' },
              h('summary', null, `Расширения CFE в профиле (${cfeBindings.length})`),
              h(
                'div',
                { style: { marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 } },
                cfeBindings.map((b, idx) => h(
                  'div',
                  { key: b.id || `cfe-${idx}`, className: 'grid3', style: { alignItems: 'end' } },
                  h('label', { className: 'field' }, 'Имя CFE', h('input', { value: b.extensionName || '', placeholder: 'MyExt', onChange: (e) => { const next = [...cfeBindings]; next[idx] = { ...b, extensionName: e.target.value }; updateDraft({ cfeBindings: next }); } })),
                  h('label', { className: 'field' }, 'Хранилище CFE', h('input', { className: 'mono', value: b.repoName || '', placeholder: 'UT_Dev_Ext', onChange: (e) => { const next = [...cfeBindings]; next[idx] = { ...b, repoName: e.target.value }; updateDraft({ cfeBindings: next }); } })),
                  h('div', { className: 'row', style: { alignItems: 'flex-end' } }, h('label', { className: 'field', style: { flex: 1 } }, 'Подпапка XML', h('input', { className: 'mono', value: b.subdir || '', placeholder: 'src/cfe/MyExt', onChange: (e) => { const next = [...cfeBindings]; next[idx] = { ...b, subdir: e.target.value }; updateDraft({ cfeBindings: next }); } })), h('button', { type: 'button', className: 'mini danger', onClick: () => updateDraft({ cfeBindings: cfeBindings.filter((_, i) => i !== idx) }) }, '✕')),
                )),
                h('button', { type: 'button', className: 'mini', style: { alignSelf: 'flex-start' }, onClick: () => updateDraft({ cfeBindings: [...cfeBindings, { id: '', extensionName: '', repoName: '', subdir: '', enabled: true }] }) }, '+ Добавить CFE'),
              ),
            ),
            h(
              'details',
              { open: slots.length > 0, className: 'subcard' },
              h('summary', null, `Параллельные слоты (slots[], ${slots.length})`),
              h(
                'div',
                { style: { marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 } },
                slots.map((s, idx) => h(
                  'div',
                  { key: s.id || `slot-${idx}`, className: 'grid3', style: { alignItems: 'end' } },
                  h('label', { className: 'field' }, 'Название слота', h('input', { value: s.name || '', placeholder: 'Слот 1', onChange: (e) => { const next = [...slots]; next[idx] = { ...s, name: e.target.value }; updateDraft({ slots: next }); } })),
                  h('label', { className: 'field' }, 'Ветка Git', h('input', { className: 'mono', value: s.branch || '', placeholder: 'feat/task-1', onChange: (e) => { const next = [...slots]; next[idx] = { ...s, branch: e.target.value }; updateDraft({ slots: next }); } })),
                  h('div', { className: 'row', style: { alignItems: 'flex-end' } }, h('label', { className: 'field', style: { flex: 1 } }, 'Папка Базы Б слота', h('input', { className: 'mono', value: s.ibPath || '', placeholder: 'C:\\1C_Bases\\slot1', onChange: (e) => { const next = [...slots]; next[idx] = { ...s, ibPath: e.target.value }; updateDraft({ slots: next }); } })), h('button', { type: 'button', className: 'mini danger', onClick: () => updateDraft({ slots: slots.filter((_, i) => i !== idx) }) }, '✕')),
                )),
                h('button', { type: 'button', className: 'mini', style: { alignSelf: 'flex-start' }, onClick: () => updateDraft({ slots: [...slots, { id: `slot-${slots.length + 1}`, name: `Слот ${slots.length + 1}`, branch: '', worktreeDir: '', ibPath: '' }] }) }, '+ Добавить слот'),
              ),
            ),
          );
          footer = h(
            React.Fragment,
            null,
            h('button', { onClick: requestCloseDrawer }, 'Отмена'),
            h('button', {
              className: 'primary',
              disabled: loading || !canSave,
              onClick: async () => {
                const bindings = [
                  { id: 'cf', kind: 'cf', repoName: drawerDraft.repoName, enabled: true },
                  ...cfeBindings
                    .filter((b) => (b.extensionName || b.repoName || '').trim())
                    .map((b) => ({
                      id: b.id || undefined,
                      kind: 'cfe',
                      extensionName: b.extensionName,
                      repoName: b.repoName,
                      subdir: b.subdir,
                      enabled: b.enabled !== false,
                    })),
                ];
                const profilePayload = {
                  id: (drawerDraft.id || '').trim() || undefined,
                  name: (drawerDraft.name || '').trim(),
                  repoHost: (drawerDraft.repoHost || '').trim(),
                  repoPort: Number(drawerDraft.repoPort || 1542),
                  repoName: (drawerDraft.repoName || '').trim(),
                  repoUser: (drawerDraft.repoUser || '').trim(),
                  repoPasswordEnv: (drawerDraft.repoPasswordEnv || '').trim(),
                  lockPolicy: drawerDraft.lockPolicy || 'early',
                  workspaceDir: (drawerDraft.workspaceDir || '').trim(),
                  standId: (drawerDraft.standId || '').trim(),
                  ibFilePath: (drawerDraft.ibFilePath || '').trim(),
                  ibServer: (drawerDraft.ibServer || '').trim(),
                  ibRef: (drawerDraft.ibRef || '').trim(),
                  ibAuthMode: drawerDraft.ibAuthMode || 'none',
                  ibUser: (drawerDraft.ibUser || '').trim(),
                  ibPasswordEnv: (drawerDraft.ibPasswordEnv || '').trim(),
                  devBaseKind: drawerDraft.devBaseKind || 'file',
                  devBaseStandId: (drawerDraft.devBaseStandId || '').trim(),
                  devBasePath: (drawerDraft.devBasePath || '').trim(),
                  devBaseServer: (drawerDraft.devBaseServer || '').trim(),
                  devBaseRef: (drawerDraft.devBaseRef || '').trim(),
                  devBaseAuthMode: drawerDraft.devBaseAuthMode || 'none',
                  devBaseUser: (drawerDraft.devBaseUser || '').trim(),
                  devBasePasswordEnv: (drawerDraft.devBasePasswordEnv || '').trim(),
                  bindings,
                  slots: slots.filter((s) => (s.name || s.id || '').trim()),
                };
                const res = await callPost('/open-1c-kit/cr/profile', { action: 'upsert', profile: profilePayload });
                if (res?.ok) forceCloseDrawer();
              },
            }, payload ? 'Сохранить профиль ХР' : 'Создать профиль ХР'),
          );
        } else if (kind === 'ibases') {
          const selCount = Object.values(ibasesSelected).filter(Boolean).length;
          title = 'Импорт баз из списка 1С (ibases.v8i)';
          subtitle = 'Фильтр прода включён; запись в импортированных базах отключена (allow_write = false)';
          body = ibasesData.length === 0
            ? h('div', { className: 'subcard muted' }, 'Список ibases.v8i не найден или пуст.')
            : ibasesData.map((b) =>
                h(
                  'label',
                  { key: b.id, className: `subcard ${!b.isProd && ibasesSelected[b.id] ? 'active' : ''}`, style: { display: 'flex', gap: 10, alignItems: 'flex-start', opacity: b.isProd ? 0.72 : 1, cursor: b.isProd ? 'not-allowed' : 'pointer' } },
                  h('input', { type: 'checkbox', disabled: b.isProd, checked: !b.isProd && Boolean(ibasesSelected[b.id]), onChange: (e) => setIbasesSelected((prev) => ({ ...prev, [b.id]: e.target.checked })) }),
                  h(
                    'div',
                    { style: { flex: 1, minWidth: 0 } },
                    h('div', { className: 'between' }, h('strong', null, b.title), b.isProd ? h(Badge, { err: true, label: 'Заблокировано (ПРОД)' }) : h(Badge, { neutral: true, label: b.kind === 'file' ? 'Файловая' : 'Сервер 1С' })),
                    h('div', { className: 'muted mono trunc' }, b.kind === 'file' ? b.file_path : `Srvr="${b.server}";Ref="${b.ref}";`),
                  ),
                ),
              );
          footer = h(
            React.Fragment,
            null,
            h('button', { onClick: forceCloseDrawer }, 'Отмена'),
            h('button', {
              className: 'primary',
              disabled: loading || selCount === 0,
              onClick: async () => {
                for (const b of ibasesData) {
                  if (b.isProd || !ibasesSelected[b.id]) continue;
                  await callPost('/open-1c-kit/stand/save', {
                    id: b.id,
                    kind: b.kind,
                    file_path: b.file_path,
                    server: b.server,
                    ref: b.ref,
                    role: 'dev',
                    workspace: viewScope && !viewScope.startsWith('__') ? viewScope : '',
                    allow_write: false,
                    projectRoot,
                  }, { refresh: false, silentNotice: true });
                }
                await fetchStatus(false, false);
                showNotice(`Импортировано баз из ibases.v8i: ${selCount}`);
                forceCloseDrawer();
              },
            }, `Импортировать выбранные (${selCount})`),
          );
        } else if (kind === 'project-rules') {
          title = drawerDraft.workspace ? `Правила проекта: ${drawerDraft.workspace}` : 'Рабочий каталог и правила проекта';
          subtitle = 'Сохраняются в рабочий каталог проекта (AGENTS.md, rules/project/, .v8-project.json)';
          body = h(
            React.Fragment,
            null,
            h('div', { className: 'probe-box ok' }, h('span', null, 'Наследует: Общие правила команды (~/.onec-ai/team-rules/)')),
            h(PathInput, { label: 'Рабочий каталог проекта', value: drawerDraft.projectRoot || '', placeholder: 'C:\\Projects\\ut11', onChange: (v) => updateDraft({ projectRoot: v }), onBrowse: () => pickFolder('Выберите рабочий каталог проекта', drawerDraft.projectRoot, (p) => updateDraft({ projectRoot: p })) }),
            h(
              'div',
              { className: 'grid2' },
              h('label', { className: 'field' }, 'Префикс доработок (devPrefix)', h('input', { value: drawerDraft.devPrefix || '', placeholder: 'ДОР_', onChange: (e) => updateDraft({ devPrefix: e.target.value }) })),
              h('label', { className: 'field' }, 'Конфигурация', h('input', { value: drawerDraft.configVersion || '', placeholder: 'УТ 11.5', onChange: (e) => updateDraft({ configVersion: e.target.value }) })),
            ),
            h('label', { className: 'field' }, 'Версия БСП (опц.)', h('input', { value: drawerDraft.bspVersion || '', placeholder: '3.1.10', onChange: (e) => updateDraft({ bspVersion: e.target.value }) })),
            h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(drawerDraft.cfeOnly), onChange: (e) => updateDraft({ cfeOnly: e.target.checked }) }), 'Только расширения (CFE-only)'),
            h(PathInput, { label: 'Локальная папка правил проекта (*.md)', value: drawerDraft.sourceDir || '', placeholder: 'D:\\Team\\ut-rules', onChange: (v) => updateDraft({ sourceDir: v }), onBrowse: () => pickFolder('Выберите папку правил проекта', drawerDraft.sourceDir, (p) => updateDraft({ sourceDir: p })) }),
            h(
              'div',
              { className: 'grid2' },
              h('label', { className: 'field' }, 'Git правил проекта (URL)', h('input', { className: 'mono', value: drawerDraft.repoUrl || '', onChange: (e) => updateDraft({ repoUrl: e.target.value }) })),
              h('label', { className: 'field' }, 'Ветка', h('input', { value: drawerDraft.branch || 'main', onChange: (e) => updateDraft({ branch: e.target.value }) })),
            ),
            h('label', { className: 'field' }, 'Заметки и запреты проекта', h('textarea', { rows: 2, value: drawerDraft.notes || '', onChange: (e) => updateDraft({ notes: e.target.value }) })),
          );
          footer = h(
            React.Fragment,
            null,
            h('button', { onClick: requestCloseDrawer }, 'Отмена'),
            h('button', {
              className: 'primary',
              disabled: loading,
              onClick: async () => {
                const res = await callPost('/open-1c-kit/project-rules/save', {
                  ...drawerDraft,
                  syncNow: true,
                });
                if (res?.ok) {
                  if (!drawerDraft.workspace && drawerDraft.projectRoot) setProjectRoot(drawerDraft.projectRoot);
                  forceCloseDrawer();
                }
              },
            }, 'Сохранить и синхронизировать'),
          );
        } else if (kind === 'agent-preview') {
          title = `Что увидит агент DSH (${payload === '__fallback__' ? 'общий каталог' : payload})`;
          subtitle = 'Реальные файлы и бюджет инструкций DSH (64 КБ)';
          body = !agentPreview
            ? h('div', { className: 'muted' }, 'Загрузка…')
            : h(
                React.Fragment,
                null,
                h(
                  'div',
                  { className: 'subcard' },
                  h('div', { className: 'between' }, h('strong', null, 'Бюджет инструкций DSH'), h(Badge, { ok: agentPreview.pct < 80, warn: agentPreview.pct >= 80, label: `${(agentPreview.totalBytes / 1024).toFixed(1)} / 64 КБ (${agentPreview.pct}%)` })),
                  h('div', { className: 'bar-track', style: { marginTop: 6 } }, h('div', { className: 'bar-fill', style: { width: `${agentPreview.pct}%` } })),
                  h('div', { className: 'muted', style: { marginTop: 6 } }, 'Новые правила подхватываются при открытии следующей сессии DSH в каталоге проекта.'),
                ),
                (agentPreview.files || []).map((f) =>
                  h('div', { key: f.label, className: 'subcard between' }, h('div', { style: { minWidth: 0 } }, h('div', null, h('strong', null, f.label)), h('div', { className: 'muted mono trunc', title: f.path }, f.path || '—')), h(Badge, { ok: f.exists, warn: !f.exists, label: f.exists ? `${f.bytes} Б` : 'нет' })),
                ),
              );
          footer = h('button', { className: 'primary', onClick: forceCloseDrawer }, 'Закрыть');
        } else if (kind === 'db-cfe-admin') {
          title = 'Справка: стенды, пароли и db-cfe-admin';
          subtitle = 'Как агент безопасно работает с тестовой базой 1С';
          body = h(
            React.Fragment,
            null,
            h('div', { className: 'subcard' }, h('strong', null, '1. Пароли через переменные среды (env)'), h('div', { className: 'muted', style: { marginTop: 4 } }, 'Пароли никогда не сохраняются в .v8-project.json и team-preset.json. Агент передаёт их через $env:<password_env>.')),
            h('div', { className: 'subcard' }, h('strong', null, '2. Работа с расширениями (.cfe)'), h('div', { className: 'muted', style: { marginTop: 4 } }, 'Используйте db-cfe-admin и ibcmd для загрузки/проверки CFE в dev/test контурах.')),
          );
          footer = h('button', { className: 'primary', onClick: forceCloseDrawer }, 'Понятно');
        }

        return h(
          React.Fragment,
          null,
          h('div', { className: 'drawer-backdrop', onClick: requestCloseDrawer }),
          h(
            'aside',
            { className: 'drawer-panel', 'data-testid': `drawer-${kind}` },
            h('div', { className: 'drawer-head' }, h('div', null, h('h3', null, title), h('div', { className: 'muted' }, subtitle)), h('button', { className: 'close-x', 'data-testid': 'drawer-close', onClick: requestCloseDrawer }, '✕')),
            drawerCloseWarn && h(
              'div',
              { className: 'banner warn', style: { borderRadius: 0 } },
              h('span', null, 'Есть несохранённые изменения. Закрыть без сохранения?'),
              h('div', { className: 'row' }, h('button', { className: 'mini danger', onClick: forceCloseDrawer }, 'Закрыть'), h('button', { className: 'mini', onClick: () => setDrawerCloseWarn(false) }, 'Остаться')),
            ),
            h('div', { className: 'drawer-body' }, body),
            h('div', { className: 'drawer-foot' }, footer),
          ),
        );
      }

      const isDirty = dirtyReasons.length > 0;

      return h(
        'div',
        { ref: pageRef, className: 'okm okm-page', 'data-testid': 'kit-manager-page' },
        h(
          'div',
          { className: 'okm-wrap' },

          // Compact Header
          h(
            'div',
            { className: 'card', style: { display: 'flex', flexDirection: 'column', gap: 10 } },
            h(
              'div',
              { className: 'okm-head' },
              h(
                'div',
                { className: 'row' },
                h('h1', null, '1C AI Kit · Панель управления'),
                h(Badge, { neutral: true, testId: 'plugin-version-badge', label: `v${pluginVersion}` }),
                status?.sandboxMode && h(Badge, { warn: true, label: 'Песочница DSH', title: 'Все изменения сохраняются только во временный профиль' }),
              ),
              h(
                'div',
                { className: 'row' },
                h('button', { disabled: loading, onClick: () => fetchStatus(false, true) }, '↻ Обновить'),
                h('button', { className: 'primary', disabled: loading || selectedRoles.length === 0, onClick: handleApply }, loading ? 'Выполняется...' : (isDirty ? 'Применить в DSH •' : 'Применить в DSH')),
              ),
            ),
            h(
              'div',
              { className: 'row' },
              h(Badge, { ok: mcpAllOk, warn: !mcpAllOk, label: mcpBadgeText, onClick: () => { setActiveTab('env'); setDiagExpanded(true); } }),
              h(Badge, { ok: platforms.length > 0, warn: platforms.length === 0, label: platforms.length > 0 ? `1С ${platforms[0].version} · .hbk (${(liteState.platform_help || []).length})` : '1С не найдена', onClick: () => setActiveTab('env') }),
              h(Badge, {
                ok: rustBslSessionOn && bslInstalled,
                warn: rustBslSessionOn && !bslInstalled,
                neutral: !rustBslSessionOn,
                label: !rustBslSessionOn
                  ? 'BSL: выкл. (сессия)'
                  : (bslInstalled ? (bslInfo.engine === 'bsl-analyzer' ? 'BSL: Rust (без Java)' : `BSL LS (${bslInfo.kind})`) : 'BSL не загружен'),
                onClick: () => setActiveTab('env'),
              }),
              h(Badge, { info: (status?.connected?.installedSkillsCount || 0) > 0, warn: (status?.connected?.installedSkillsCount || 0) === 0, label: `${roleTitles || 'Нет ролей'} · ${status?.connected?.installedSkillsCount || 0} скиллов`, onClick: () => setActiveTab('team') }),
              scopeMode !== 'auto' && h(Badge, { info: scopeMode === 'always', neutral: scopeMode === 'off', warn: scopeMode === 'preset_only', label: `1С: ${scopeMode}`, onClick: () => setActiveTab('env') }),
            ),
          ),

          // Sticky DSH dirty bar
          isDirty && h(
            'div',
            { className: 'sticky-dirty' },
            h('span', null, 'Не применено в профиль DSH: ', h('strong', null, dirtyReasons.join(', '))),
            h(
              'div',
              { className: 'row' },
              h('button', { className: 'mini', disabled: loading, onClick: () => { syncFormFromStatus(status, true); showNotice('Несохранённые изменения профиля DSH отменены'); } }, 'Отменить'),
              h('button', { className: 'primary mini', disabled: loading || selectedRoles.length === 0, onClick: handleApply }, 'Применить в DSH'),
            ),
          ),

          // Persistent restart banner
          restartNeeded && h(
            'div',
            { className: 'banner warn' },
            h('span', null, 'Профиль DSH обновлён. Перезапустите DeepSeek Harness для активации новых MCP-серверов.'),
            h('button', { className: 'close-x', onClick: () => setRestartNeeded(false) }, '×'),
          ),

          // Operation progress / done / error card
          (() => {
            if (!opStatus || (opStatus.status !== 'running' && opStatus.status !== 'error' && opStatus.steps?.length === 0)) return null;
            const opKeyId = `${opStatus.startedAt || ''}:${opStatus.title || opStatus.name || ''}`;
            if (opStatus.status !== 'running' && opStatus.status !== 'error' && dismissedOpId === opKeyId) return null;
            const durSec = opStatus.startedAt ? Math.max(0, Math.round(((opStatus.finishedAt ? Date.parse(opStatus.finishedAt) : Date.now()) - Date.parse(opStatus.startedAt)) / 1000)) : 0;
            if (opStatus.status === 'done') {
              return h(
                'div',
                { className: 'banner ok' },
                h(
                  'div',
                  { className: 'row', style: { flex: 1 } },
                  h(Badge, { ok: true, label: 'Готово' }),
                  h('strong', null, opStatus.title || opStatus.name || 'Операция'),
                  h('span', { className: 'muted' }, `${durSec} с`),
                  Array.isArray(opStatus.tail) && opStatus.tail.length > 0 && h('details', null, h('summary', { style: { fontSize: 11.5 } }, 'Лог'), h('pre', { className: 'mono', style: { fontSize: 11, maxHeight: 110, overflow: 'auto', marginTop: 4, padding: 8, borderRadius: 6, background: 'var(--okm-page-bg)' } }, opStatus.tail.slice(-12).join('\n'))),
                ),
                h('button', { className: 'close-x', onClick: () => setDismissedOpId(opKeyId) }, '×'),
              );
            }
            return h(
              'div',
              { className: 'card', style: { borderLeft: `4px solid ${opStatus.status === 'error' ? 'var(--okm-err)' : 'var(--okm-accent)'}`, display: 'flex', flexDirection: 'column', gap: 8 } },
              h(
                'div',
                { className: 'between' },
                h('strong', null, opStatus.title || opStatus.name || 'Операция'),
                h('div', { className: 'row' }, h(Badge, { err: opStatus.status === 'error', warn: opStatus.status === 'running', label: opStatus.status === 'error' ? 'Ошибка' : `Выполняется · ${opStatus.progressPct || 0}%` }), opStatus.status !== 'running' && h('button', { className: 'close-x', onClick: () => setDismissedOpId(opKeyId) }, '×')),
              ),
              h('div', { className: 'bar-track' }, h('div', { className: 'bar-fill', style: { width: `${opStatus.progressPct || 0}%` } })),
              Array.isArray(opStatus.steps) && opStatus.steps.length > 0 && h('div', { className: 'grid3' }, opStatus.steps.map((st) => h('div', { key: st.id, className: 'subcard', style: { padding: '5px 8px', fontSize: 12 } }, `${st.status === 'done' ? '✓' : st.status === 'running' ? '⟳' : st.status === 'error' ? '✗' : '•'} ${st.label}`))),
              Array.isArray(opStatus.tail) && opStatus.tail.length > 0 && h('pre', { className: 'mono', style: { fontSize: 11, maxHeight: 96, overflow: 'auto', margin: 0, padding: 8, borderRadius: 6, background: 'var(--okm-page-bg)' } }, opStatus.tail.slice(-8).join('\n')),
            );
          })(),

          // 3 Tabs
          h(
            'div',
            { className: 'tabs', role: 'tablist' },
            TABS.map((t) =>
              h('button', {
                key: t.id,
                type: 'button',
                role: 'tab',
                'aria-selected': activeTab === t.id ? 'true' : 'false',
                'data-testid': `tab-${t.id}`,
                className: activeTab === t.id ? 'active' : '',
                onClick: () => { setActiveTab(t.id); setNotice(''); },
              }, t.label),
            ),
          ),

          activeTab === 'work' && renderWorkTab(),
          activeTab === 'team' && renderTeamTab(),
          activeTab === 'env' && renderEnvTab(),
        ),

        // Toast notifications
        notice && h(
          'div',
          { className: 'toast-box' },
          h('div', { className: `banner ${noticeErr ? 'err' : 'ok'}`, style: { boxShadow: '0 8px 24px rgba(0,0,0,0.28)' } }, h('span', null, notice), h('button', { className: 'close-x', onClick: () => setNotice('') }, '×')),
        ),

        renderDrawer(),
      );
    }

    function ChatKitChip({ placement = 'composer', sessionId = '' } = {}) {
      ensureStyles();
      const [open, setOpen] = useState(false);
      const [info, setInfo] = useState(null);
      const [guards, setGuards] = useState({ rejectInvalidBsl: false, piiFilterEnabled: false });
      const [quickMsg, setQuickMsg] = useState('');
      const [busy, setBusy] = useState(false);

      const loadChipStatus = useCallback(async (force = false) => {
        if (!force && typeof document !== 'undefined' && document.hidden) return;
        try {
          const r = await apiFetch(`${baseUrl()}/open-1c-kit/status`);
          if (!r.ok) return;
          const d = await readJsonSafe(r);
          if (d?.ok) {
            setInfo(d);
            if (d.guards) setGuards(d.guards);
          }
        } catch {
          // ignore
        }
      }, []);

      // P0 Hidden-tab aware status sync for ChatKitChip
      useEffect(() => {
        let cancelled = false;
        const tick = (force = false) => {
          if (cancelled) return;
          void loadChipStatus(force);
        };
        tick(true);
        const timer = setInterval(() => tick(false), 30000);
        const onVisibility = () => {
          if (typeof document !== 'undefined' && !document.hidden) tick(true);
        };
        const onStateSync = () => tick(false);
        if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
          document.addEventListener('visibilitychange', onVisibility);
        }
        if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
          window.addEventListener(STATE_SYNC_EVENT, onStateSync);
        }
        return () => {
          cancelled = true;
          clearInterval(timer);
          if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
            document.removeEventListener('visibilitychange', onVisibility);
          }
          if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
            window.removeEventListener(STATE_SYNC_EVENT, onStateSync);
          }
        };
      }, [loadChipStatus]);

      const effectiveSid = String(sessionId || info?.scope?.activeSessionId || 'default');
      const scopeCfg = info?.scope || { onecContextMode: 'auto', sessionOverrides: {} };
      const globalMode = String(scopeCfg.onecContextMode || 'auto');
      const sessionOverride = scopeCfg.sessionOverrides?.[effectiveSid] || null;

      const crData = info?.cr || { profiles: [], activeProfileId: '', lastRuns: {} };
      const crProfiles = Array.isArray(crData.profiles) ? crData.profiles : [];
      const activeCrId = String(crData.activeProfileId || crProfiles[0]?.id || '').trim();
      const activeCrRuns = (activeCrId && crData.lastRuns?.[activeCrId]) || {};
      const rustBslOn = info?.sessionToggles?.rustBslEnabled !== false;

      const flashMsg = (text) => {
        setQuickMsg(text);
        setTimeout(() => setQuickMsg(''), 4500);
      };

      const toggleOpt = async (key) => {
        const next = { ...guards, [key]: !guards[key] };
        setGuards(next);
        try {
          await apiFetch(`${baseUrl()}/open-1c-kit/guards/save`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ guards: next }),
          });
          notifyStateChanged();
        } catch { /* ignore */ }
      };

      const applySessionMode = async (mode) => {
        setBusy(true);
        try {
          const overrideVal = mode === 'auto' ? null : mode;
          const res = await apiFetch(`${baseUrl()}/open-1c-kit/scope`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ sessionId: effectiveSid, sessionOverride: overrideVal }),
          });
          const data = await readJsonSafe(res);
          if (data?.ok && data.scope) {
            setInfo((prev) => (prev ? { ...prev, scope: data.scope } : prev));
            notifyStateChanged();
            flashMsg(mode === 'on' ? '1С вкл. для чата' : mode === 'off' ? 'Не-1С для чата' : 'Авто для чата');
          }
        } catch { /* ignore */ }
        setBusy(false);
      };

      const runChatCrOp = async (op, label) => {
        setOpen(false);
        flashMsg(`⏳ ${label}…`);
        try {
          const res = await apiFetch(`${baseUrl()}/open-1c-kit/cr/op`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              operation: op,
              profileId: activeCrId,
              ...(CR_BG_OPS.has(op) ? { background: true } : { syncWaitSec: 5 }),
            }),
          });
          const data = await readJsonSafe(res);
          flashMsg(data?.summary || (data?.ok ? `✓ ${label}` : (data?.error || 'Ошибка CR')));
          notifyStateChanged();
        } catch (err) {
          flashMsg(`Ошибка: ${err?.message || err}`);
        }
      };

      const switchChatCrProfile = async (profileId, name) => {
        setOpen(false);
        if (profileId === activeCrId) return;
        try {
          const res = await apiFetch(`${baseUrl()}/open-1c-kit/cr/profile`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ action: 'switch', profileId }),
          });
          const data = await readJsonSafe(res);
          if (data?.ok) {
            if (data.cr) setInfo((prev) => (prev ? { ...prev, cr: data.cr } : prev));
            notifyStateChanged();
            flashMsg(`ХР: ${name || profileId}`);
          }
        } catch { /* ignore */ }
      };

      const cmdItems = [
        { label: '🧭 Диагностика среды', cmd: '/help-1c' },
        { label: '📄 Акт приёмки', cmd: '/receipt' },
        { label: '📐 Спецификация OpenSpec', cmd: '/opsx-propose' },
      ];

      const modeLabel = sessionOverride === 'on' ? ' · 1С' : sessionOverride === 'off' ? ' · Не 1С' : (globalMode === 'off' ? ' · Выкл' : '');

      return h(
        'div',
        { className: 'okm', style: { position: 'relative', display: 'inline-flex', alignItems: 'center', gap: 6 } },
        h(
          'button',
          {
            type: 'button',
            className: 'mini',
            'data-testid': `kit-chat-chip-${placement}`,
            'aria-expanded': open ? 'true' : 'false',
            onClick: () => setOpen((v) => !v),
          },
          `⚡ Команды 1С${modeLabel}${guards.piiFilterEnabled ? ' · ПДн' : ''}${guards.rejectInvalidBsl ? ' · BSL' : ''}${!rustBslOn ? ' · BSL выкл' : ''}`,
        ),
        quickMsg && h('span', { className: 'muted', style: { fontSize: 11 } }, quickMsg),
        open && h(
          'div',
          {
            className: 'pop-menu',
            'data-testid': 'kit-chat-popover',
            style: {
              top: placement === 'hero' ? 32 : 'auto',
              bottom: placement === 'hero' ? 'auto' : 34,
              left: placement === 'hero' ? 'auto' : 0,
              right: placement === 'hero' ? 0 : 'auto',
              width: 315,
              maxWidth: 'calc(100vw - 24px)',
            },
          },
          h('div', { className: 'pop-head' }, h('span', null, 'Режим 1С в этой сессии'), h('span', { className: 'mono' }, `глоб: ${globalMode}`)),
          h(
            'div',
            { className: 'mode-seg', role: 'group', 'aria-label': 'Режим 1С для сессии' },
            h('button', {
              type: 'button',
              disabled: busy,
              className: `mode-seg-btn${!sessionOverride ? ' active' : ''}`,
              'data-testid': 'chat-session-mode-auto',
              onClick: () => applySessionMode('auto'),
            }, 'Авто'),
            h('button', {
              type: 'button',
              disabled: busy,
              className: `mode-seg-btn${sessionOverride === 'on' ? ' active ok' : ''}`,
              'data-testid': 'chat-session-mode-on',
              onClick: () => applySessionMode('on'),
            }, '1С вкл'),
            h('button', {
              type: 'button',
              disabled: busy,
              className: `mode-seg-btn${sessionOverride === 'off' ? ' active' : ''}`,
              'data-testid': 'chat-session-mode-off',
              onClick: () => applySessionMode('off'),
            }, 'Не 1С'),
          ),
          h('div', { className: 'pop-sep' }),
          cmdItems.map((it) =>
            h('button', {
              key: it.cmd,
              type: 'button',
              className: 'pop-item',
              onClick: () => {
                if (typeof navigator !== 'undefined' && navigator?.clipboard?.writeText) {
                  navigator.clipboard.writeText(it.cmd).catch(() => {});
                }
                setOpen(false);
                flashMsg(`Скопировано: ${it.cmd}`);
              },
            }, h('span', null, it.label), h('span', { className: 'mono muted', style: { fontSize: 10.5 } }, it.cmd)),
          ),
          crProfiles.length > 0 && h(
            React.Fragment,
            null,
            h('div', { className: 'pop-sep' }),
            h('div', { className: 'pop-head' }, h('span', null, '📦 Хранилище 1С (CR)')),
            [
              ['sync_and_apply', '🔄 А → XML → Б'],
              ['sync_workspace', '⬇ Обновить из ХР'],
              ['apply_dev', '⚡ Применить в Б'],
            ].map(([op, lbl]) => {
              const runBadge = formatCrRunBadge(activeCrRuns[op]);
              return h(
                'button',
                {
                  key: op,
                  type: 'button',
                  className: 'pop-item',
                  'data-testid': `chat-cr-op-${op}`,
                  title: CR_ACTION_TOOLTIPS[op],
                  onClick: () => runChatCrOp(op, lbl),
                },
                h('span', null, lbl),
                h('span', { className: 'mono muted', style: { fontSize: 10.5 } }, runBadge || 'в фоне'),
              );
            }),
            crProfiles.map((cp) => {
              const isAct = cp.id === activeCrId;
              return h(
                'button',
                {
                  key: `chat-cr-prof-${cp.id}`,
                  type: 'button',
                  className: `pop-item${isAct ? ' active' : ''}`,
                  'data-testid': `chat-cr-profile-${cp.id}`,
                  onClick: () => switchChatCrProfile(cp.id, cp.name),
                },
                h('span', null, `${isAct ? '★ ' : '○ '}${cp.name || cp.id}`),
                h('span', { className: 'mono muted', style: { fontSize: 10.5 } }, cp.repoName || cp.id),
              );
            }),
          ),
          h('div', { className: 'pop-sep' }),
          h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.rejectInvalidBsl), onChange: () => toggleOpt('rejectInvalidBsl') }), 'Pre-write BSL guard'),
          h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: Boolean(guards.piiFilterEnabled), onChange: () => toggleOpt('piiFilterEnabled') }), 'Фильтр РФ ПДн (/pii)'),
        ),
      );
    }

    function KitOverlayHost() {
      return null;
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('sidebar.panellist', () =>
          ctx.slots.register({ name: 'sidebar.panellist', id: PANEL_ID, order: 25, label: '1C AI Kit' }, Icon),
        );
        ctx.slots.inject('main', () =>
          ctx.slots.register({ name: 'main', key: PANEL_ID }, () => h(KitErrorBoundary, { Component: KitManagerPage })),
        );
        try {
          ctx.slots.inject('conversation.hero.options', () =>
            ctx.slots.register(
              { name: 'conversation.hero.options', id: `${PANEL_ID}.hero-chip`, order: 25 },
              (p) => h(KitErrorBoundary, { compact: true, Component: ChatKitChip, componentProps: { ...(p || {}), placement: 'hero' } }),
            ),
          );
          ctx.slots.inject('conversation.composer.dock', () =>
            ctx.slots.register(
              { name: 'conversation.composer.dock', id: `${PANEL_ID}.chat-chip`, order: 25 },
              (p) => h(KitErrorBoundary, { compact: true, Component: ChatKitChip, componentProps: { ...(p || {}), placement: 'composer' } }),
            ),
          );
          ctx.slots.inject('shell.overlay', () =>
            ctx.slots.register(
              { name: 'shell.overlay', id: `${PANEL_ID}.overlay`, order: 25 },
              () => h(KitErrorBoundary, { compact: true, Component: KitOverlayHost }),
            ),
          );
        } catch {
          // Optional conversation/overlay slots may be absent in older DSH builds
        }
      },
    };
  },
});
