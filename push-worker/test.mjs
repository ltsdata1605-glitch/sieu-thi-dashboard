import { encryptPayload, vapidHeader } from "./worker.js";
import nodeCrypto from "node:crypto";
const b = s=>Buffer.from(s,"base64url");
// RFC 8291 §5
const asPriv="yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw", asPub="BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
const uaPriv="q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94", uaPub="BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
const auth="BTBZMqHH6r4Tts7J_aSIgg", salt="DGv6ra1nlYgDCS1FRnbzlw";
const expected="DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN";
const pb=b(asPub); const jwk={kty:"EC",crv:"P-256",d:asPriv,x:pb.subarray(1,33).toString("base64url"),y:pb.subarray(33).toString("base64url")};
const priv=await crypto.subtle.importKey("jwk",jwk,{name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
const pub=await crypto.subtle.importKey("raw",pb,{name:"ECDH",namedCurve:"P-256"},true,[]);
const out=await encryptPayload({keys:{p256dh:uaPub,auth}},"When I grow up, I want to be a watermelon",{privateKey:priv,publicKey:pub},new Uint8Array(b(salt)));
console.log("RFC8291 vector:", Buffer.from(out).toString("base64url")===expected ? "PASS" : "FAIL\n"+Buffer.from(out).toString("base64url"));
// independent decrypt round-trip with node:crypto
const ua=nodeCrypto.createECDH("prime256v1"); ua.generateKeys(); const au=nodeCrypto.randomBytes(16);
const msg="Xin chào 🔔 dữ liệu mới";
const body=Buffer.from(await encryptPayload({keys:{p256dh:ua.getPublicKey().toString("base64url"),auth:au.toString("base64url")}},msg));
const s2=body.subarray(0,16), idlen=body[20], asP=body.subarray(21,21+idlen), ct=body.subarray(21+idlen);
const sh=ua.computeSecret(asP);
const ikm=Buffer.from(nodeCrypto.hkdfSync("sha256",sh,au,Buffer.concat([Buffer.from("WebPush: info\0"),ua.getPublicKey(),asP]),32));
const cek=Buffer.from(nodeCrypto.hkdfSync("sha256",ikm,s2,Buffer.from("Content-Encoding: aes128gcm\0"),16));
const nonce=Buffer.from(nodeCrypto.hkdfSync("sha256",ikm,s2,Buffer.from("Content-Encoding: nonce\0"),12));
const d=nodeCrypto.createDecipheriv("aes-128-gcm",cek,nonce); d.setAuthTag(ct.subarray(ct.length-16));
const pt=Buffer.concat([d.update(ct.subarray(0,ct.length-16)),d.final()]);
console.log("round-trip:", pt.subarray(0,pt.length-1).toString()===msg && pt[pt.length-1]===2 ? "PASS":"FAIL");
// VAPID
const kp=nodeCrypto.generateKeyPairSync("ec",{namedCurve:"prime256v1"}); const j=kp.privateKey.export({format:"jwk"});
const rawPub=Buffer.concat([Buffer.from([4]),b(j.x),b(j.y)]).toString("base64url");
const h=await vapidHeader("https://web.push.apple.com/abc",{VAPID_PUBLIC:rawPub,VAPID_PRIVATE:j.d,VAPID_SUBJECT:"mailto:x@y.z"});
const tok=h.match(/t=([^,]+)/)[1]; const [hh,pp,ss]=tok.split(".");
const ok=nodeCrypto.verify("sha256",Buffer.from(hh+"."+pp),{key:kp.publicKey,dsaEncoding:"ieee-p1363"},b(ss));
console.log("VAPID JWT:", ok?"PASS":"FAIL", JSON.parse(b(pp)).aud);
