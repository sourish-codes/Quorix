/* Independent browser verification. Trust anchor is a previously trusted local validator set. */
(() => {
  const enc=new TextEncoder();
  function canonical(v){if(v===null||typeof v!=="object")return JSON.stringify(v).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";return "{"+Object.keys(v).sort().map(k=>canonical(k)+":"+canonical(v[k])).join(",")+"}"}
  function bytes(hex){if(typeof hex!=="string"||hex.length%2||!/^[0-9a-f]*$/i.test(hex))throw Error("invalid hex");return Uint8Array.from(hex.match(/.{2}/g)||[],x=>parseInt(x,16))}
  function hex(buf){return [...new Uint8Array(buf)].map(n=>n.toString(16).padStart(2,"0")).join("")}
  function join(...chunks){const out=new Uint8Array(chunks.reduce((n,c)=>n+c.length,0));let pos=0;for(const c of chunks){out.set(c,pos);pos+=c.length}return out}
  async function sha(v){return new Uint8Array(await crypto.subtle.digest("SHA-256",v))}
  async function signed(publicKey,domain,body,sig){const k=await crypto.subtle.importKey("raw",bytes(publicKey),{name:"Ed25519"},false,["verify"]);return crypto.subtle.verify("Ed25519",k,bytes(sig),enc.encode(canonical([domain,body])))}
  async function verifyBundle(bundle,trusted,chain){
    if(!window.isSecureContext||!crypto.subtle)throw Error("Browser cryptography needs loopback secure context.");
    const {header,hash,certificate,round,proof,kind}=bundle;
    if(header.chain!==chain||hex(await sha(enc.encode(canonical(header))))!==hash||!Number.isInteger(round)||round<0)return false;
    const quorum=Math.floor(Object.keys(trusted).length*2/3)+1;
    if(!Array.isArray(certificate)||certificate.length<quorum||certificate.length>Object.keys(trusted).length||new Set(certificate.map(v=>v.node)).size!==certificate.length)return false;
    for(const v of certificate){
      if(!Object.hasOwn(trusted,v.node)||v.chain!==chain||v.height!==header.height||v.round!==round||v.phase!=="precommit"||v.value!==hash)return false;
      const {sig,...body}=v;if(!await signed(trusted[v.node],"quorix/vote/v1",body,sig))return false;
    }
    const expected=kind==="transaction"?header.tx_root:kind==="state"?header.state_root:null;
    if(!expected||!Number.isInteger(proof.index)||!Number.isInteger(proof.count)||proof.index<0||proof.index>=proof.count||proof.count>1_000_000)return false;
    let index=proof.index,n=proof.count,h=await sha(join(Uint8Array.of(0),enc.encode(canonical(proof.value)))),pos=0;
    while(n>1){const p=proof.path[pos++];if(!p||p.side!==(index%2?"left":"right")||p.hash.length!==64)return false;const s=bytes(p.hash);if(index%2===0&&index+1===n&&hex(s)!==hex(h))return false;h=await sha(join(Uint8Array.of(1),...(index%2?[s,h]:[h,s])));index=Math.floor(index/2);n=Math.ceil(n/2)}
    return pos===proof.path.length&&hex(h)===expected;
  }
  window.QuorixProof={verifyBundle};
})();
