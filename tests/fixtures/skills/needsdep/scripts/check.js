// Print the version of the declared npm dependency.
const ms = require("ms");
console.log("ms", require("ms/package.json").version, ms(60000));
