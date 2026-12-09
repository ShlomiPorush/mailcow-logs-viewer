// The browser loads the i18n core before any application script.
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const core = new vm.Script(fs.readFileSync(path.join(__dirname, '../../frontend/i18n/core.js'), 'utf8'));
function createContext(...args) {
    const context = vm.createContext(...args);
    core.runInContext(context);
    return context;
}
module.exports = { ...vm, createContext, runInNewContext(code, sandbox, options) {
    return vm.runInContext(code, createContext(sandbox), options);
} };
