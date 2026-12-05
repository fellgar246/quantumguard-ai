const { createHash: hash } = require("node:crypto");

throw new Error("synthetic source must never execute");
hash("sha256").update("synthetic data");
