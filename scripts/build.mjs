import {writeFile,mkdir} from 'node:fs/promises';
import vm from 'node:vm';
import path from 'node:path';
import {root,bundle} from './bundle.mjs';
const b=await bundle();vm.runInThisContext(b.core+'\n'+b.pack);const C=makeCore();
await mkdir(path.join(root,'dist'),{recursive:true});await writeFile(path.join(root,'dist/pefex.html'),await makePack(C,b).clean());console.log('Built dist/pefex.html');
