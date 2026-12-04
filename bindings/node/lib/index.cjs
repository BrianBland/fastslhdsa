'use strict';
// Node.js entry point: the native addon (Node-API) of this platform.
const { createApi } = require('./core.cjs');
const native = require('./native.cjs');

module.exports = createApi(native.load(), 'native');
