import { test } from 'node:test'
import assert from 'node:assert/strict'
import { domainDiff, mergeDomainDraft, parseDomainDraft } from '../src/domainDraft.ts'

test('preset merge preserves Medal and other user domains', () => {
  const installed = 'example.org\nmedal.tv\napi.medal.tv\ncdn.medal.tv'
  const result = mergeDomainDraft(installed, ['EXAMPLE.ORG.', 'youtube.com', 'youtube.com'])
  assert.deepEqual(result.split('\n'), [...installed.split('\n'), 'youtube.com'])
  assert.deepEqual(domainDiff(installed.split('\n'), result.split('\n')), { added: ['youtube.com'], removed: [] })
})
test('merge preserves invalid draft entries for correction instead of deleting them', () => {
  const result = mergeDomainDraft('example.org\nnot-valid', ['new.example'])
  assert.equal(result, 'example.org\nnot-valid\nnew.example')
  assert.equal(parseDomainDraft(result).valid, false)
})
test('canonical normalization and duplicates', () => {
  assert.deepEqual(parseDomainDraft('*.EXAMPLE.org, .example.org.\nmedal.tv'), { domains: ['example.org','medal.tv'], invalid: [], valid: true })
})
test('invalid, IP address, empty and oversized lists block apply', () => {
  for (const value of ['','https://example.org','192.0.2.1','a..org','a'.repeat(64)+'.org',Array.from({length:8193},(_,i)=>'n'+i+'.com').join('\n')]) {
    assert.equal(parseDomainDraft(value).valid,false,value.slice(0,40))
  }
})
test('diff explicitly lists removed domains and ignoring order alone', () => {
  assert.deepEqual(domainDiff(['a.org','b.org'],['b.org','a.org']),{added:[],removed:[]})
  assert.deepEqual(domainDiff(['a.org','b.org'],['b.org','c.org']),{added:['c.org'],removed:['a.org']})
})

test('comments, numeric hosts and semicolons match backend', () => {
  assert.deepEqual(parseDomainDraft('# note\n.example.org;medal.tv # custom').domains,['example.org','medal.tv'])
  assert.equal(parseDomainDraft('999.9.9.9').valid,false)
})
