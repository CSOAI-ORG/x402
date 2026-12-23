import {readFileSync,readdirSync} from 'node:fs';
import {evaluate,digest} from './candidate-checker.mjs';
let n=0;
const keys=JSON.parse(readFileSync('new-fixtures/key-set.json'));
for(const name of readdirSync('new-fixtures').filter(x=>x.endsWith('.json')&&x!=='key-set.json').sort()){
 const f=JSON.parse(readFileSync('new-fixtures/'+name));
 const result=evaluate(f.pointer,f.record,keys,f.context);
 if(result.verdict!==f.expected||result.commitment!==(f.expected?'not_evaluated':f.commitment)||result.authority!=='NOT_EVALUATED')throw Error(name);
 n++;
}
if(n!==32)throw Error('frozen bank changed');
console.log(JSON.stringify({frozen_new_fixtures:n,bank_read_only:true,authority:'NOT_EVALUATED'}));
