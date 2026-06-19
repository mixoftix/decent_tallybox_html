// General-purpose utility functions for Tallybox Wallet

// Base58 encoding
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE = BigInt(ALPHABET.length);

/**
 * Encodes a BigInt to Base58 string.
 * @param {BigInt} value - The number to encode.
 * @returns {string} Base58 encoded string.
 */
function encodeBase58(value) {
    let result = '';
    while (value > 0n) {
        result += ALPHABET[Number(value % BASE)];
        value /= BASE;
    }
    return result.split('').reverse().join('');
}

/**
 * Converts a hex string to a byte array.
 * @param {string} hex - Hexadecimal string.
 * @returns {Uint8Array} Byte array.
 */
function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
    }
    return bytes;
}

/**
 * Converts a byte array to a hex string.
 * @param {Uint8Array} bytes - Byte array.
 * @returns {string} Hexadecimal string.
 */
function bytesToHex(bytes) {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Computes SHA-256 hash of an input string.
 * @param {string} input - Input string to hash.
 * @returns {Promise<string>} Hex-encoded SHA-256 hash.
 */
async function sha256(input) {
    const data = new TextEncoder().encode(input);
    const hash = await crypto.subtle.digest('SHA-256', data);
    return bytesToHex(new Uint8Array(hash));
}

/**
 * Performs modular exponentiation (base^exponent mod modulus).
 * @param {BigInt} base - Base number.
 * @param {BigInt} exponent - Exponent.
 * @param {BigInt} modulus - Modulus.
 * @returns {BigInt} Result of modular exponentiation.
 */
function modPow(base, exponent, modulus) {
    let result = 1n;
    base %= modulus;
    while (exponent > 0n) {
        if (exponent & 1n) result = (result * base) % modulus;
        base = (base * base) % modulus;
        exponent >>= 1n;
    }
    return result;
}

/**
 * Generates a random string of specified length and type.
 * @param {number} length - Length of the string.
 * @param {string} type - Type of characters ('digit' or 'key').
 * @returns {string} Random string.
 */
function generateRandomString(length, type) {
    const chars = type === 'digit' ? '0123456789' : 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let result = '';
    for (let i = 0; i < length; i++) {
        result += chars[Math.floor(Math.random() * chars.length)];
    }
    return result;
}

/**
 * Encrypts text with AES using custom padding and PBKDF2-derived key.
 * @param {string} plainText - Text to encrypt (expected 64-char hex string).
 * @param {string} secret - Secret key (at least 64 characters, hex string).
 * @returns {Promise<string>} Base64-encoded encrypted text.
 * @throws {Error} If inputs are invalid or encryption fails.
 */
async function aesEncryptWithCustomPadding(plainText, secret) {
    if (secret.length < 64) {
        throw new Error("Secret key must be at least 64 characters");
    }
    if (!/^[0-9a-fA-F]{64,}$/.test(secret)) {
        throw new Error("Secret key must be a hex string");
    }
    if (!/^[0-9a-fA-F]{64}$/.test(plainText)) {
        throw new Error("Plaintext must be a 64-character hex string");
    }

    const aesPassword = secret.substring(0, 32); // First 32 hex chars
    const ivInput = secret.substring(32, 48);   // Next 16 hex chars
    const aesSalt = secret.substring(48, 64);   // Last 16 hex chars

    console.log("aesPassword:", aesPassword);
    console.log("ivInput:", ivInput);
    console.log("aesSalt:", aesSalt);

    // Use ASCII bytes for IV (matches Java's getBytes("ASCII"))
    const aesIV = CryptoJS.enc.Utf8.parse(ivInput); // 16 bytes (ASCII values)
    console.log("AES IV (hex):", aesIV.toString(CryptoJS.enc.Hex));

    // PBKDF2 with ASCII-encoded password and salt
    const key = CryptoJS.PBKDF2(aesPassword, CryptoJS.enc.Utf8.parse(aesSalt), {
        keySize: 256 / 32, // 32 bytes
        iterations: 3
    });

    console.log("PBKDF2 key (hex):", key.toString(CryptoJS.enc.Hex));

    // Generate random padding (0–99 chars)
    const leftPaddingSize = Math.floor(Math.random() * 100); // 0–99
    const leftPadding = generateRandomString(leftPaddingSize, 'key'); // a-zA-Z
    const rightPaddingSize = Math.floor(Math.random() * 100); // 0–99
    const rightPadding = generateRandomString(rightPaddingSize, 'key'); // a-zA-Z

    console.log("Left padding size:", leftPaddingSize);
    console.log("Right padding size:", rightPaddingSize);

    const paddedText = `${leftPadding}|${plainText}|${rightPadding}`;
    console.log("Padded text:", paddedText);

    let encrypted;
    try {
        encrypted = CryptoJS.AES.encrypt(paddedText, key, {
            iv: aesIV,
            mode: CryptoJS.mode.CBC,
            padding: CryptoJS.pad.Pkcs7
        });
    } catch (e) {
        throw new Error("AES encryption failed: " + e.message);
    }

    const base64 = encrypted.toString(); // CryptoJS Base64 (no newlines)
    console.log("Encrypted Base64:", base64);

    return base64;
}

/**
 * Decrypts AES-encrypted text with custom padding and PBKDF2-derived key.
 * @param {string} encryptedBase64 - Base64-encoded encrypted text (may include newlines).
 * @param {string} secret - Secret key (at least 64 characters, hex string).
 * @returns {Promise<string>} Decrypted text.
 * @throws {Error} If inputs are invalid or decryption fails.
 */
async function aesDecryptWithCustomPadding(encryptedBase64, secret) {
    if (secret.length < 64) {
        throw new Error("Secret key must be at least 64 characters");
    }
    if (!/^[0-9a-fA-F]{64,}$/.test(secret)) {
        throw new Error("Secret key must be a hex string");
    }

    const aesPassword = secret.substring(0, 32);
    const ivInput = secret.substring(32, 48);
    const aesSalt = secret.substring(48, 64);

    console.log("aesPassword:", aesPassword);
    console.log("ivInput:", ivInput);
    console.log("aesSalt:", aesSalt);

    // Use ASCII bytes for IV (matches Java's getBytes("ASCII"))
    const aesIV = CryptoJS.enc.Utf8.parse(ivInput); // 16 bytes (ASCII values)
    console.log("AES IV (hex):", aesIV.toString(CryptoJS.enc.Hex));

    // PBKDF2 with ASCII-encoded password and salt
    const key = CryptoJS.PBKDF2(aesPassword, CryptoJS.enc.Utf8.parse(aesSalt), {
        keySize: 256 / 32,
        iterations: 3
    });

    console.log("PBKDF2 key (hex):", key.toString(CryptoJS.enc.Hex));

    // Handle Java's Base64.DEFAULT (strip newlines)
    const cleanedBase64 = encryptedBase64.replace(/\n/g, '');
    let ciphertext;
    try {
        ciphertext = CryptoJS.enc.Base64.parse(cleanedBase64);
        console.log("Ciphertext length:", ciphertext.sigBytes);
        console.log("Ciphertext (hex):", ciphertext.toString(CryptoJS.enc.Hex));
    } catch (e) {
        throw new Error("Invalid Base64 encoding: " + e.message);
    }

    let decrypted;
    try {
        decrypted = CryptoJS.AES.decrypt(
            { ciphertext: ciphertext },
            key,
            { iv: aesIV, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }
        );
    } catch (e) {
        throw new Error("AES decryption failed: " + e.message);
    }

    // Log raw decrypted bytes
    const decryptedHex = decrypted.toString(CryptoJS.enc.Hex);
    console.log("Decrypted hex:", decryptedHex);

    // Decode padded text
    let paddedText;
    try {
        paddedText = decrypted.toString(CryptoJS.enc.Utf8);
        console.log("Padded text:", paddedText);
    } catch (e) {
        throw new Error("Failed to decode decrypted data: " + e.message);
    }

    const parts = paddedText.split('|');
    if (parts.length !== 3) {
        throw new Error("Invalid padding format: expected 'left|data|right', got " + paddedText);
    }

    const plaintext = parts[1];
    if (!/^[0-9a-fA-F]{64}$/.test(plaintext)) {
        throw new Error("Decrypted private key is not a 64-character hex string: " + plaintext);
    }

    return plaintext;
}