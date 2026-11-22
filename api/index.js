'use strict';

const os = require('os');
const path = require('path');
const { createServer } = require('../src/server');

// Use ephemeral /tmp vault on read-only serverless filesystems (Vercel)
const vaultDir = process.env.VAULT_DIR || path.join(os.tmpdir(), 'sefaz-ai-nfe-vault');
const server = createServer({ vaultDir });

module.exports = (req, res) => {
  server.emit('request', req, res);
};
