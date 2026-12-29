// Passkey login (login card) and registration (self-service dashboard). The
// endpoint URLs come from data-* attributes on the button that starts each one.
(function () {
  'use strict';

  // WebAuthn wants ArrayBuffers; the server speaks base64url.
  function b64uToBuf(b64u) {
    var b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    var raw = atob(b64), buf = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
    return buf.buffer;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), raw = '';
    for (var i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
    return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function fetchOptions(url) {
    var response = await fetch(url);
    if (!response.ok) throw new Error('Server error fetching options');
    var options = await response.json();
    if (options.error) throw new Error(options.error);
    return options;
  }

  async function postCredential(url, body, failureMessage) {
    var response = await fetch(url, {
      method:  'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': (document.querySelector('meta[name="csrf-token"]') || {}).content || '',
      },
      body:    JSON.stringify(body),
    });
    var result = await response.json();
    if (!response.ok) throw new Error(result.error || failureMessage);
    return result;
  }

  function disableIfUnsupported(button) {
    if (window.PublicKeyCredential) return;
    button.disabled = true;
    button.title    = 'This browser does not support passkeys.';
  }

  // ── Login ──────────────────────────────────────────────────────────────
  var loginButton = document.getElementById('pk-login-btn');
  if (loginButton) {
    var loginStatus = document.getElementById('pk-login-status');
    disableIfUnsupported(loginButton);

    loginButton.addEventListener('click', async function () {
      loginStatus.classList.add('d-none');
      loginButton.disabled    = true;
      loginButton.textContent = 'Waiting for passkey…';
      try {
        var options = await fetchOptions(loginButton.dataset.startUrl);

        var assertion = await navigator.credentials.get({
          publicKey: {
            challenge:        b64uToBuf(options.challenge),
            rpId:             options.rpId,
            userVerification: options.userVerification,
            allowCredentials: [],
            timeout:          options.timeout || 60000,
          },
        });

        var result = await postCredential(loginButton.dataset.finishUrl, {
          id:   assertion.id,
          type: assertion.type,
          response: {
            clientDataJSON:    bufToB64u(assertion.response.clientDataJSON),
            authenticatorData: bufToB64u(assertion.response.authenticatorData),
            signature:         bufToB64u(assertion.response.signature),
            userHandle: assertion.response.userHandle
              ? bufToB64u(assertion.response.userHandle)
              : null,
          },
        }, 'Login failed');

        window.location.href = result.totp_required
          ? loginButton.dataset.totpUrl
          : loginButton.dataset.successUrl;
      } catch (err) {
        loginStatus.textContent = err.message;
        loginStatus.classList.remove('d-none');
        loginButton.disabled    = false;
        loginButton.textContent = 'Sign in with a Passkey';
      }
    });
  }

  // ── Registration ───────────────────────────────────────────────────────
  var addButton = document.getElementById('pk-add-btn');
  if (addButton) {
    var addForm        = document.getElementById('pk-add-form');
    var registerButton = document.getElementById('pk-add-go');
    var cancelButton   = document.getElementById('pk-add-cancel');
    var addStatus      = document.getElementById('pk-add-status');
    disableIfUnsupported(addButton);

    addButton.addEventListener('click', function () {
      addForm.classList.remove('d-none');
      addButton.classList.add('d-none');
    });
    cancelButton.addEventListener('click', function () {
      addForm.classList.add('d-none');
      addButton.classList.remove('d-none');
      addStatus.classList.add('d-none');
    });

    registerButton.addEventListener('click', async function () {
      addStatus.textContent = 'Starting…';
      addStatus.classList.remove('d-none');
      registerButton.disabled = true;
      try {
        var options = await fetchOptions(registerButton.dataset.startUrl);

        options.challenge = b64uToBuf(options.challenge);
        options.user.id   = b64uToBuf(options.user.id);
        if (options.excludeCredentials) {
          options.excludeCredentials = options.excludeCredentials.map(function (credential) {
            return Object.assign({}, credential, { id: b64uToBuf(credential.id) });
          });
        }

        var credential = await navigator.credentials.create({ publicKey: options });

        await postCredential(registerButton.dataset.finishUrl, {
          id:       credential.id,
          rawId:    bufToB64u(credential.rawId),
          type:     credential.type,
          nickname: document.getElementById('pk-nickname').value,
          response: {
            clientDataJSON:    bufToB64u(credential.response.clientDataJSON),
            attestationObject: bufToB64u(credential.response.attestationObject),
            transports:        credential.response.getTransports ? credential.response.getTransports() : [],
          },
        }, 'Registration failed');

        window.location.reload();
      } catch (err) {
        addStatus.textContent   = 'Error: ' + err.message;
        registerButton.disabled = false;
      }
    });
  }
})();
