// Demo checkout service - deliberately uses legacy cryptography.
const forge = require("node-forge");
const crypto = require("crypto");

function generateRsaKeyPair() {
  return forge.pki.rsa.generateKeyPair(1024); // nosemgrep
}

function sessionToken(user) {
  return crypto.createHash("sha1").update(user).digest("hex"); // nosemgrep
}

const TLS_CIPHERS = [
  "TLS_RSA_WITH_AES_128_CBC_SHA",
  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
];

// PQC pilot: hybrid key exchange for internal gateway
const PQ_GROUP = "X25519MLKEM768";
