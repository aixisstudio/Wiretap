import { test, expect } from 'vitest'
import { decision, groupRows } from './AskInbox'
const row = { process: '1000:/app/test', remote_ip: '192.0.2.2', remote_port: 443, proto: 'TCP', request_id: 'a' }

test('keeps unique requests even with shared names and endpoints', () => {
  const groups = groupRows([row, {...row, request_id:'b'}, {...row, process:'0:/app/test'}])
  expect(groups.size).toBe(2)
  expect(groups.get(row.process)).toHaveLength(2)
})
test('unidentified and once decisions cannot broaden scope', () => {
  for (const body of [decision({...row, process:null}, 'permanent', true, true), decision(row,'once',true,false)]) {
    expect(body.once).toBe(true)
    expect(body.all_destinations).toBe(false)
    expect(body.lifetime).toBe('session')
  }
})
test('app and lifetime bind to the selected request', () => {
  expect(decision(row, 'exit', true, false)).toEqual({...row, allow:false, lifetime:'exit', once:false, all_destinations:true})
})
test('shared brokers cannot broaden decisions', () => {
  expect(decision({...row, once_only:true}, 'permanent', true, true))
    .toMatchObject({once:true, all_destinations:false, lifetime:'session'})
})
