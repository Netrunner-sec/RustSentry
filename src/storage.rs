use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use zeroize::Zeroizing;
use std::{io::{self, Read, Write}, path::Path, fs::OpenOptions};
const MAX: usize = 1024*1024;
fn err()->io::Error { io::Error::other("secure storage operation failed") }
fn random(buf:&mut [u8])->io::Result<()> { getrandom::getrandom(buf).map_err(|_|err()) }
pub fn new_key()->io::Result<Zeroizing<[u8;32]>> { let mut k=Zeroizing::new([0;32]); random(&mut *k)?; Ok(k) }
pub fn seal(key:&[u8;32], data:&[u8])->io::Result<Vec<u8>> {
 if data.len()>MAX {return Err(err())} let mut nonce=[0u8;12]; random(&mut nonce)?;
 let cipher=Aes256Gcm::new_from_slice(key).map_err(|_|err())?;
 let mut out=b"RSS1".to_vec(); out.extend_from_slice(&nonce);
 out.extend(cipher.encrypt(Nonce::from_slice(&nonce),data).map_err(|_|err())?); Ok(out)
}
pub fn open(key:&[u8;32], data:&[u8])->io::Result<Zeroizing<Vec<u8>>> {
 if data.len()<32 || data.len()>MAX+32 || &data[..4]!=b"RSS1" {return Err(err())}
 let cipher=Aes256Gcm::new_from_slice(key).map_err(|_|err())?;
 Ok(Zeroizing::new(cipher.decrypt(Nonce::from_slice(&data[4..16]),&data[16..]).map_err(|_|err())?))
}
fn read(path:&Path, limit:usize)->io::Result<Vec<u8>> { let mut b=Vec::new(); std::fs::File::open(path)?.take((limit+1) as u64).read_to_end(&mut b)?; if b.len()>limit {return Err(err())} Ok(b) }
fn create(path:&Path, data:&[u8])->io::Result<()> { let mut f=OpenOptions::new().write(true).create_new(true).open(path)?; if let Err(e)=f.write_all(data).and_then(|_|f.sync_all()){drop(f);let _=std::fs::remove_file(path);return Err(e)} Ok(()) }
pub fn store(path:&Path,key:&[u8;32],data:&[u8])->io::Result<()> {create(path,&seal(key,data)?)}
pub fn load(path:&Path,key:&[u8;32])->io::Result<Zeroizing<Vec<u8>>> {open(key,&read(path,MAX+32)?)}
pub fn backup(source:&Path,dest:&Path,key:&[u8;32])->io::Result<()> {let b=read(source,MAX+32)?; let _verified=open(key,&b)?;create(dest,&b)}
pub fn recover(source:&Path,dest:&Path,key:&[u8;32])->io::Result<()> {backup(source,dest,key)}
#[cfg(windows)]
#[allow(unsafe_code)] // Scoped Windows DPAPI FFI exception.
fn dpapi(input:&[u8], protect:bool)->io::Result<Zeroizing<Vec<u8>>> {
 use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::{CryptProtectData,CryptUnprotectData,CRYPT_INTEGER_BLOB,CRYPTPROTECT_UI_FORBIDDEN}};
 use std::ptr::{null,null_mut};
 if input.is_empty() || input.len()>65536 {return Err(err())}
 let mut owned=Zeroizing::new(input.to_vec());
 let blob=CRYPT_INTEGER_BLOB{cbData:owned.len() as u32,pbData:owned.as_mut_ptr()};
 let mut out=CRYPT_INTEGER_BLOB{cbData:0,pbData:null_mut()};
 // Windows owns the output allocation; release it with LocalFree after copying.
 let ok=unsafe {if protect {CryptProtectData(&blob,null(),null(),null(),null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)} else {CryptUnprotectData(&blob,null_mut(),null(),null(),null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)}};
 if ok==0 {return Err(io::Error::last_os_error())}
 if out.pbData.is_null(){return Err(err())}
 let result=unsafe {let bytes=std::slice::from_raw_parts_mut(out.pbData,out.cbData as usize); let copy=Zeroizing::new(bytes.to_vec()); use zeroize::Zeroize; bytes.zeroize(); LocalFree(out.pbData.cast()); copy}; Ok(result)
}
#[cfg(windows)]
pub fn save_key(path:&Path,key:&[u8;32])->io::Result<()> {create(path,&dpapi(key,true)?)}
#[cfg(windows)]
pub fn load_key(path:&Path)->io::Result<Zeroizing<[u8;32]>> {let raw=dpapi(&read(path,65536)?,false)?; if raw.len()!=32{return Err(err())} let mut key=Zeroizing::new([0;32]);key.copy_from_slice(&raw);Ok(key)}
pub fn self_check()->io::Result<()> {let k=new_key()?;let b=seal(&k,b"self-check")?;if open(&k,&b)?.as_slice()!=b"self-check" {return Err(err())} Ok(())}
