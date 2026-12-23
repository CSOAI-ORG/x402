import {readFileSync} from 'node:fs';
import {evaluate,digest} from './candidate-checker.mjs';
const keys=JSON.parse(readFileSync('../fixtures/key-set.json'));
const hashes=JSON.parse(readFileSync('historical-sha256.json'));
let n=0;
for(const [file,hash] of Object.entries(hashes)){
 const raw=readFileSync('../'+file);if(digest(raw)!==hash)throw Error('history changed: '+file);
 if(file.endsWith('key-set.json'))continue;
 const f=JSON.parse(raw),want=f.expect.verdict==='valid'?null:f.expect.reason;
 if(evaluate(f.pointer,f.record,keys).verdict!==want)throw Error(file);
 n++;
}
if(n!==28)throw Error('coverage');
console.log(JSON.stringify({old_fixtures:n,byte_pins:Object.keys(hashes).length,old_files_unchanged:true}));
