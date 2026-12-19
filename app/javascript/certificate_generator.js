// Offers to make a private key and a self-signed certificate in the browser for a sandbox
// configuration, the same kind as the command in the developer documentation makes:
//
//   openssl req -nodes -x509 -days 365 -newkey rsa:2048 -keyout private.pem -out public.crt
//
// The keys come from Web Crypto. The certificate goes into the same file input as an uploaded
// one. The private key is offered as a download and nothing in this file sends it anywhere.
//
// babel.config.js adds no polyfills to this file. Everything past the checks in
// certificateGeneratorSetup runs only in a browser that has Web Crypto and can put a file in a
// file input, and such a browser already has the rest of what is used here.

const DAY_IN_MS = 24 * 60 * 60 * 1000;

// The longest common name X.509 allows (ub-common-name in RFC 5280)
const COMMON_NAME_MAX_LENGTH = 64;

// DER tags
const INTEGER = 0x02;
const BIT_STRING = 0x03;
const UTF8_STRING = 0x0c;
const UTC_TIME = 0x17;
const GENERALIZED_TIME = 0x18;
const SEQUENCE = 0x30;
const SET = 0x31;
const VERSION = 0xa0;

// 2.5.4.3, commonName
const COMMON_NAME_OID = [0x06, 0x03, 0x55, 0x04, 0x03];

// 1.2.840.113549.1.1.11, sha256WithRSAEncryption, with the NULL parameters it requires
const SHA256_WITH_RSA = [
  SEQUENCE, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];

const showElement = (element) => element.classList.remove('display-none');
const hideElement = (element) => element.classList.add('display-none');

const concatBytes = (parts) => {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  parts.forEach((part) => {
    out.set(part, offset);
    offset += part.length;
  });
  return out;
};

// One DER value: a tag, the length of the contents, then the contents.
const der = (tag, ...contents) => {
  const body = concatBytes(contents);
  let header;
  if (body.length < 0x80) {
    header = [tag, body.length];
  } else if (body.length < 0x100) {
    header = [tag, 0x81, body.length];
  } else if (body.length < 0x10000) {
    header = [tag, 0x82, body.length >> 8, body.length & 0xff];
  } else {
    throw new RangeError('Too long to encode');
  }
  return concatBytes([header, body]);
};

const encodeText = (text) => new TextEncoder().encode(text);

// X.509 writes a year before 2050 with two digits and a later one with four.
const derTime = (date) => {
  const digits = date.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  if (date.getUTCFullYear() < 2050) {
    return der(UTC_TIME, encodeText(`${digits.slice(2)}Z`));
  }
  return der(GENERALIZED_TIME, encodeText(`${digits}Z`));
};

const derName = (commonName) =>
  der(SEQUENCE, der(SET, der(SEQUENCE, COMMON_NAME_OID, der(UTF8_STRING, encodeText(commonName)))));

// The Partner Portal removes a certificate by its serial number, so no two may share one.
const derRandomSerial = () => {
  const serial = crypto.getRandomValues(new Uint8Array(16));
  // A serial number is positive, and its first byte is not zero so it is in its shortest form.
  serial[0] = (serial[0] & 0x7f) | 0x01;
  return der(INTEGER, serial);
};

const pem = (label, bytes) => {
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  const lines = btoa(binary).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
};

/**
 * Whether this browser can make a key pair. Web Crypto is missing in an old browser and on a page
 * that was not loaded over HTTPS.
 *
 * @returns {boolean}
 */
export function canCreateCertificate() {
  return typeof crypto !== 'undefined' && !!crypto.subtle && typeof TextEncoder === 'function';
}

/**
 * Makes a 2048-bit RSA key pair and a certificate for the public key, signed with the private key.
 *
 * @param {Object} options
 * @param {string} options.commonName The name to put in the certificate
 * @param {number} [options.days] How many days the certificate lasts
 * @param {Date} [options.now] When the certificate starts
 * @returns {Promise<{privateKey: string, certificate: string}>} Both PEM encoded
 */
export function createCertificate({ commonName, days = 365, now = new Date() }) {
  const algorithm = {
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  };

  return crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']).then((keys) =>
    crypto.subtle.exportKey('spki', keys.publicKey).then((publicKey) => {
      // The certificate is self-signed, so the same name is both its issuer and its subject.
      const name = derName(commonName.slice(0, COMMON_NAME_MAX_LENGTH));
      const validity = der(
        SEQUENCE,
        derTime(now),
        derTime(new Date(now.getTime() + (days * DAY_IN_MS))),
      );
      const toBeSigned = der(
        SEQUENCE,
        der(VERSION, der(INTEGER, [2])), // version 3
        derRandomSerial(),
        SHA256_WITH_RSA,
        name,
        validity,
        name,
        new Uint8Array(publicKey),
      );

      return crypto.subtle.sign(algorithm.name, keys.privateKey, toBeSigned).then((signature) =>
        crypto.subtle.exportKey('pkcs8', keys.privateKey).then((privateKey) => ({
          privateKey: pem('PRIVATE KEY', new Uint8Array(privateKey)),
          certificate: pem('CERTIFICATE', der(
            SEQUENCE,
            toBeSigned,
            SHA256_WITH_RSA,
            der(BIT_STRING, [0], new Uint8Array(signature)),
          )),
        })));
    }));
}

// A page can put a file in a file input only through DataTransfer, which an older browser cannot
// make.
const canAttachFiles = () => {
  try {
    return typeof File === 'function' && !!new DataTransfer().items;
  } catch {
    return false;
  }
};

/**
 * Sets up the offer on a page that has the cert file input and the generator partial
 * (service_providers/_certificate_generator.html.erb). Does nothing anywhere else.
 */
export function certificateGeneratorSetup() {
  // Selectors
  const generator = document.querySelector('.js-cert-generator');
  const pemInput = document.querySelector('.js-pem-input');

  if (!generator || !pemInput || !canCreateCertificate() || !canAttachFiles()) { return; }

  const createButton = generator.querySelector('.js-cert-generator-button');
  const status = generator.querySelector('.js-cert-generator-status');
  const downloads = generator.querySelector('.js-cert-generator-downloads');
  const privateKeyLink = generator.querySelector('.js-cert-generator-private-key');
  const certificateLink = generator.querySelector('.js-cert-generator-certificate');
  const friendlyName = document.getElementById('service_provider_friendly_name');
  const prodConfigOptions = document.querySelectorAll(
    'input[type="radio"][name="service_provider[prod_config]"]',
  );
  const messages = generator.dataset;

  let downloadUrls = [];
  let isCreating = false;
  let isAttached = false;
  let isPrivateKeySaved = false;
  let isOwnChange = false;

  // Functions
  const setStatus = (message, isError = false) => {
    status.textContent = message;
    status.classList.toggle('usa-error-message', isError);
  };

  // Tells the rest of the form that the file input changed, as choosing a file would.
  const announceChange = () => {
    isOwnChange = true;
    pemInput.dispatchEvent(new Event('change', { bubbles: true }));
    isOwnChange = false;
  };

  const forgetCertificate = () => {
    downloadUrls.forEach((url) => URL.revokeObjectURL(url));
    downloadUrls = [];
    privateKeyLink.setAttribute('href', '#');
    certificateLink.setAttribute('href', '#');
    hideElement(downloads);
    setStatus('');
    isAttached = false;
    isPrivateKeySaved = false;
  };

  const detachCertificate = () => {
    if (!isAttached) { return; }
    forgetCertificate();
    pemInput.value = '';
    announceChange();
  };

  const attachCertificate = (certificate) => {
    const file = new File([certificate], 'public.crt', { type: 'application/x-x509-ca-cert' });
    const transfer = new DataTransfer();
    transfer.items.add(file);
    pemInput.files = transfer.files;
    if (pemInput.files.length !== 1) { throw new Error('The file input did not take the file'); }
    announceChange();
  };

  const offerDownload = (link, contents, type) => {
    const url = URL.createObjectURL(new Blob([contents], { type }));
    downloadUrls.push(url);
    link.setAttribute('href', url);
  };

  const commonName = () => (friendlyName && friendlyName.value.trim())
    || messages.commonName
    || messages.defaultName;

  const handleCreated = (pair) => {
    offerDownload(privateKeyLink, pair.privateKey, 'application/x-pem-file');
    offerDownload(certificateLink, pair.certificate, 'application/x-x509-ca-cert');
    // Attaching comes last. If the browser refuses, nothing is left half done.
    attachCertificate(pair.certificate);
    isAttached = true;
    showElement(downloads);
    setStatus(messages.ready);
    privateKeyLink.focus();
  };

  const handleFailed = () => {
    forgetCertificate();
    setStatus(messages.failed, true);
  };

  const handleCreate = () => {
    if (isCreating) { return; }

    isCreating = true;
    createButton.setAttribute('aria-disabled', 'true');
    // A second certificate replaces the first, whose private key is about to be forgotten.
    detachCertificate();
    setStatus(messages.working);

    createCertificate({ commonName: commonName() })
      .then(handleCreated)
      .catch(handleFailed)
      .then(() => {
        isCreating = false;
        createButton.removeAttribute('aria-disabled');
      });
  };

  const handlePrivateKeySaved = () => {
    isPrivateKeySaved = true;
    setStatus(messages.ready);
  };

  // The private key exists only on this page. Leaving before saving it would leave a certificate
  // in the configuration that nothing can use.
  const handleSubmit = (event) => {
    if (!isAttached || isPrivateKeySaved) { return; }

    event.preventDefault();
    // Rails UJS disables the submit button when a submit event reaches the document.
    event.stopPropagation();
    setStatus(messages.unsaved, true);
    privateKeyLink.focus();
  };

  // A person who chooses a file of their own is no longer uploading the certificate made here.
  const handleFileChosen = () => {
    if (!isOwnChange) { forgetCertificate(); }
  };

  const isProdConfig = () => {
    for (let i = 0; i < prodConfigOptions.length; i++) {
      if (prodConfigOptions[i].checked && prodConfigOptions[i].value === 'true') { return true; }
    }
    return false;
  };

  // A self-signed certificate is for the sandbox only.
  const toggleGenerator = () => {
    if (isProdConfig()) {
      detachCertificate();
      hideElement(generator);
    } else {
      showElement(generator);
    }
  };

  // Page initialization
  toggleGenerator();

  // Event triggers
  createButton.addEventListener('click', handleCreate);
  privateKeyLink.addEventListener('click', handlePrivateKeySaved);
  pemInput.addEventListener('change', handleFileChosen);
  if (pemInput.form) { pemInput.form.addEventListener('submit', handleSubmit); }
  for (let i = 0; i < prodConfigOptions.length; i++) {
    prodConfigOptions[i].addEventListener('change', toggleGenerator);
  }
}
