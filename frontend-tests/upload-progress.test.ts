import assert from 'node:assert/strict';
import test from 'node:test';

import { uploadBytes } from '../lib/api.ts';

type Listener = (event: Record<string, unknown>) => void;

class EventTargetStub {
  listeners = new Map<string, Listener[]>();
  addEventListener(name: string, listener: Listener) {
    this.listeners.set(name, [...(this.listeners.get(name) || []), listener]);
  }
  emit(name: string, event: Record<string, unknown> = {}) {
    for (const listener of this.listeners.get(name) || []) listener(event);
  }
}

class XMLHttpRequestStub extends EventTargetStub {
  static status = 200;
  static responseText = '{"status":"COMPLETED"}';
  upload = new EventTargetStub();
  status = 0;
  statusText = '';
  responseText = '';
  method = '';
  url = '';
  sent: unknown;
  open(method: string, url: string) { this.method = method; this.url = url; }
  setRequestHeader() {}
  send(body: unknown) {
    this.sent = body;
    this.upload.emit('progress', {lengthComputable:true,loaded:37,total:100});
    this.upload.emit('progress', {lengthComputable:true,loaded:100,total:100});
    this.status = XMLHttpRequestStub.status;
    this.responseText = XMLHttpRequestStub.responseText;
    this.emit('load');
  }
}

globalThis.XMLHttpRequest = XMLHttpRequestStub as unknown as typeof XMLHttpRequest;

void test('uploadBytes reports browser byte progress and completes from the real response', async () => {
  XMLHttpRequestStub.status = 200;
  XMLHttpRequestStub.responseText = '{"status":"COMPLETED"}';
  const events: Array<[number,number]> = [];
  const result = await uploadBytes<{status:string}>('/uploads/u/content?project_id=p', {type:'application/zip'} as File, (loaded,total)=>events.push([loaded,total]));
  assert.deepEqual(events, [[37,100],[100,100]]);
  assert.equal(result.status, 'COMPLETED');
});

void test('uploadBytes rejects a failed backend upload instead of reporting success', async () => {
  XMLHttpRequestStub.status = 503;
  XMLHttpRequestStub.responseText = '{"detail":"upload failed"}';
  await assert.rejects(() => uploadBytes('/uploads/u/content?project_id=p', {type:'application/zip'} as File, ()=>{}), /upload failed/);
});
