// PEFEX bridge for the Go standard distribution's vendored XChaCha20-Poly1305.
// This wrapper does not implement any cryptographic primitive.
package main
import (
 "syscall/js"
 "golang.org/x/crypto/chacha20poly1305"
)
func bytes(v js.Value) []byte { b:=make([]byte,v.Get("byteLength").Int()); js.CopyBytesToGo(b,v); return b }
func run(_ js.Value, a []js.Value) any {
 if len(a)!=5 {return nil}
 key,nonce,data,aad:=bytes(a[1]),bytes(a[2]),bytes(a[3]),bytes(a[4]); defer clear(key)
 if len(key)!=32 || len(nonce)!=24 {return nil}
 c,e:=chacha20poly1305.NewX(key); if e!=nil{return nil}
 var out []byte
 if a[0].Bool(){out=c.Seal(nil,nonce,data,aad)}else{out,e=c.Open(nil,nonce,data,aad); if e!=nil{return nil}}
 result:=js.Global().Get("Uint8Array").New(len(out)); js.CopyBytesToJS(result,out); return result
}
func main(){ f:=js.FuncOf(run); js.Global().Set("pefexXChaCha",f); select{} }
