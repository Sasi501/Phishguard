// OCI31 — ONNX feature-schema contract tests (pure JS, no browser needed).
// Guards the Python↔JS parity contract: the vector fed to the ONNX session
// must be ordered exactly as model_meta.json declares, which mirrors
// backend/ml/feature_extractor.py MODEL_FEATURE_NAMES.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { extractFeatures, extractFeatureMap, MODEL_FEATURE_NAMES } from '../src/feature_extractor.js';

const here = dirname(fileURLToPath(import.meta.url));
const meta = JSON.parse(readFileSync(join(here, '../model/model_meta.json'), 'utf8'));

test('JS MODEL_FEATURE_NAMES identical to model_meta.json (order matters)', () => {
  assert.deepEqual([...MODEL_FEATURE_NAMES], meta.feature_names);
});

test('num_features consistent with schema', () => {
  assert.equal(meta.num_features, meta.feature_names.length);
  assert.equal(MODEL_FEATURE_NAMES.length, meta.num_features);
});

test('extractFeatures emits a vector of exactly num_features', () => {
  const v = extractFeatures('https://example.com/path?q=1', meta.feature_names);
  assert.ok(v instanceof Float32Array);
  assert.equal(v.length, meta.num_features);
  assert.ok(v.every(Number.isFinite));
});

test('extractFeatures throws on unknown feature (schema drift guard)', () => {
  assert.throws(
    () => extractFeatures('https://example.com', [...meta.feature_names, 'nonexistent_feature']),
    /Feature schema mismatch/,
  );
});

test('extractFeatures output follows meta ordering, not hardcoded order', () => {
  const reversed = [...meta.feature_names].reverse();
  const a = extractFeatures('https://a.example/x?y=1', meta.feature_names);
  const b = extractFeatures('https://a.example/x?y=1', reversed);
  // url_length is index 0 in schema; reversed it is last — vectors must differ.
  assert.notDeepEqual([...a], [...b]);
  assert.equal(b[b.length - 1], a[0]);
});

test('bare domain canonicalises path to / (OCI12 parity)', () => {
  const bare = extractFeatureMap('https://example.com');
  const slash = extractFeatureMap('https://example.com/');
  assert.equal(bare.path_length, slash.path_length);
});
