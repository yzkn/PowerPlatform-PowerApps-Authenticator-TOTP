/* 秘密鍵の行のフォームに、TOTP（RFC 6238）の認証コードを表示する。コードは画面に出すだけで、列には保存しない */
var TotpButton = window.TotpButton || {};
(function () {
    'use strict';
    const VIEW = 'WebResource_totp';
    const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

    // フォームを読み込み直しても 1 つだけ動くように、関数の外で持つ
    let _timer = null;
    let _run = 0;

    const stop = function () {
        _run++;
        if (_timer !== null) {
            window.clearInterval(_timer);
            _timer = null;
        }
    };

    const decodeBase32 = function (text) {
        const s = text.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
        const bytes = [];
        let buffer = 0;
        let bits = 0;
        for (const c of s) {
            const v = BASE32.indexOf(c);
            if (v < 0) { throw new Error('秘密鍵に使えない文字があります。使えるのは、A～Z と 2～7 です。'); }
            buffer = ((buffer << 5) | v) & 0xfff;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                bytes.push((buffer >> bits) & 0xff);
            }
        }
        if (!bytes.length) { throw new Error('秘密鍵が短すぎます。'); }
        return new Uint8Array(bytes);
    };

    // 秘密鍵そのもの、または otpauth:// の URI を読み取る
    const parse = function (value) {
        const text = value.trim();
        const at = text.indexOf('?');
        const query = new URLSearchParams(at < 0 ? '' : text.slice(at + 1));
        if (/^otpauth:/i.test(text) && !/^otpauth:\/\/totp\//i.test(text)) { throw new Error('TOTP 以外の形式には対応していません。'); }
        const secret = at < 0 ? text : query.get('secret');
        if (!secret) { throw new Error('URI に secret がありません。'); }
        const digits = Number(query.get('digits') || 6);
        const period = Number(query.get('period') || 30);
        const hash = HASHES[(query.get('algorithm') || 'SHA1').toUpperCase().replace('-', '')];
        if (![6, 7, 8].includes(digits) || !Number.isInteger(period) || period < 1 || !hash) { throw new Error('URI の digits、period、algorithm のどれかに対応していません。'); }
        return { bytes: decodeBase32(secret), digits: digits, period: period, hash: hash };
    };

    const generate = async function (options, seconds) {
        const counter = Math.floor(seconds / options.period);
        const message = new DataView(new ArrayBuffer(8));
        message.setUint32(0, Math.floor(counter / 0x100000000));
        message.setUint32(4, counter % 0x100000000);
        const key = await crypto.subtle.importKey('raw', options.bytes, { name: 'HMAC', hash: options.hash }, false, ['sign']);
        const mac = new DataView(await crypto.subtle.sign('HMAC', key, message.buffer));
        const offset = mac.getUint8(mac.byteLength - 1) & 0xf;
        return String((mac.getUint32(offset) & 0x7fffffff) % Math.pow(10, options.digits)).padStart(options.digits, '0');
    };

    // getContentWindow() は、中の HTML を読み込み終える前に返ることがあるので、要素がそろうまで待つ
    const openView = async function (control) {
        for (let i = 0; i < 100; i++) {
            const view = await control.getContentWindow();
            if (view && view.document && view.document.readyState !== 'loading' && view.document.getElementById('status')) { return view; }
            await new Promise(function (resolve) { window.setTimeout(resolve, 100); });
        }
        return null;
    };

    const start = async function (formContext) {
        stop();
        const run = _run;
        const control = formContext.getControl(VIEW);
        const attribute = formContext.getAttribute('ya_key');
        if (!control || !attribute) { return; }
        const view = await openView(control);
        if (run !== _run || !view) { return; }

        // フォームを離れたら止める。フォームが描画し直されて表示部だけが読み込み直されたときは、つなぎ直す
        view.addEventListener('pagehide', function () {
            if (run !== _run) { return; }
            stop();
            const stopped = _run;
            window.setTimeout(function () {
                if (stopped === _run) { start(formContext).catch(function () { }); }
            }, 500);
        }, { once: true });

        const doc = view.document;
        const el = function (id) { return doc.getElementById(id); };
        const show = function (message) {
            el('message').textContent = message;
            el('message').hidden = !message;
            el('panel').hidden = !!message;
        };
        const value = attribute.getValue();
        if (!value) {
            const secured = formContext.ui.getFormType() !== 1 && attribute.getUserPrivilege && !attribute.getUserPrivilege().canRead;
            show(secured ? '秘密鍵を読む権限がありません。管理者に、列のセキュリティ プロファイルへの追加を依頼してください。' : '秘密鍵を入力すると、認証コードを表示します。');
            return;
        }

        let options;
        try {
            options = parse(value);
        } catch (e) {
            show(e.message);
            return;
        }

        let counter = -1;
        let code = '';
        el('status').textContent = '';
        el('left').max = options.period;
        el('copy').onclick = async function () {
            try {
                await view.navigator.clipboard.writeText(code);
                el('status').textContent = 'コピーしました。';
            } catch (e) {
                el('status').textContent = 'コピーできませんでした。コードを選択してコピーしてください。';
            }
        };
        const tick = async function () {
            const now = Date.now() / 1000;
            const current = Math.floor(now / options.period);
            if (current !== counter) {
                const next = await generate(options, now);
                if (run !== _run) { return; }
                counter = current;
                code = next;
                el('code').textContent = code;
                el('status').textContent = '';
            }
            const left = options.period - Math.floor(now % options.period);
            el('left').value = left;
            el('seconds').textContent = '残り ' + left + ' 秒';
        };
        try {
            await tick();
        } catch (e) {
            show('認証コードを作成できませんでした。');
            return;
        }
        if (run !== _run) { return; }
        show('');
        _timer = window.setInterval(tick, 1000);
    };

    const onKeyChange = function (executionContext) { return start(executionContext.getFormContext()); };

    this.formOnLoad = function (executionContext) {
        const formContext = executionContext.getFormContext();
        const attribute = formContext.getAttribute('ya_key');
        if (attribute) {
            attribute.removeOnChange(onKeyChange);
            attribute.addOnChange(onKeyChange);
        }
        return start(formContext);
    };
    this.parse = parse;
    this.generate = generate;
}).call(TotpButton);
