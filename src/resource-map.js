import { RESOURCE_TYPE_TO_DIRECTIVE } from './constants.js';

export class ResourceMap {
  constructor() {
    /** @type {Map<string, Set<string>>} */
    this.map = new Map();
  }

  addRequest(url, resourceType, siteOrigin) {
    const directive = RESOURCE_TYPE_TO_DIRECTIVE[resourceType];
    if (!directive) return;

    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return;
    }

    // Handle special schemes
    if (parsed.protocol === 'data:') {
      this._add(directive, 'data:');
      return;
    }
    if (parsed.protocol === 'blob:') {
      this._add(directive, 'blob:');
      return;
    }

    const origin = parsed.origin;
    if (origin === siteOrigin) {
      this._add(directive, "'self'");
    } else {
      this._add(directive, origin);
    }
  }

  _add(directive, value) {
    if (!this.map.has(directive)) {
      this.map.set(directive, new Set());
    }
    this.map.get(directive).add(value);
  }

  merge(other) {
    for (const [directive, sources] of other.map) {
      for (const source of sources) {
        this._add(directive, source);
      }
    }
  }

  getDirectives() {
    const result = {};
    for (const [directive, sources] of this.map) {
      result[directive] = [...sources].sort();
    }
    return result;
  }

  toJSON() {
    return this.getDirectives();
  }
}
