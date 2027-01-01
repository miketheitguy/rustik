//! Narrow dynamic boundary for the installed Yubico libfido2 ABI. No search through
//! the working directory or profile, no shell, no vendor plug-ins.
#![allow(unsafe_code)]
use super::*;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr::null,
    sync::Arc,
};
type Handle = *mut c_void;
type Bytes = *const u8;
type Text = *const c_char;
#[cfg(target_arch = "x86_64")]
const LIB: &str = "/usr/lib/x86_64-linux-gnu/libfido2.so.1";
#[cfg(target_arch = "aarch64")]
const LIB: &str = "/usr/lib/aarch64-linux-gnu/libfido2.so.1";

// Optional libfido2 ABI for CTAP 2.2 hmac-secret-mc. Older installations
// keep using a verified assertion immediately after makeCredential.
struct MakePrf {
    set_salt: unsafe extern "C" fn(Handle, Bytes, usize) -> c_int,
    secret_ptr: unsafe extern "C" fn(Handle) -> Bytes,
    secret_len: unsafe extern "C" fn(Handle) -> usize,
}
impl MakePrf {
    fn load(lib: &libloading::Library) -> Option<Self> {
        // SAFETY: Yubico fido.h signatures. Api owns the trusted system library
        // for the entire lifetime of these private function pointers.
        unsafe {
            Some(Self {
                set_salt: *lib.get(b"fido_cred_set_hmac_salt\0").ok()?,
                secret_ptr: *lib.get(b"fido_cred_hmac_secret_ptr\0").ok()?,
                secret_len: *lib.get(b"fido_cred_hmac_secret_len\0").ok()?,
            })
        }
    }
}
macro_rules! api {
    ($($name:ident($($arg:ty),*) $(-> $result:ty)?;)+)=>{
        struct Api{
            mc:Option<MakePrf>,
            _lib:libloading::Library,
            $($name:unsafe extern "C" fn($($arg),*) $(-> $result)?,)+
        }
        impl Api{
            fn load()->Result<Self>{
                let path=[LIB,"/usr/lib64/libfido2.so.1","/usr/lib/libfido2.so.1"].into_iter().find(|p|Path::new(p).is_file()).context("Install libfido2.so.1")?;
                let path = crate::linux::trusted_module(Path::new(path))?;
                // SAFETY: Only system library paths. These signatures follow Yubico fido.h,
                // all symbols are resolved before use, and the library outlives every handle.
                unsafe {
                    let lib=libloading::Library::new(path)?;
                    Ok(Self{mc:MakePrf::load(&lib),$($name:*lib.get(concat!(stringify!($name),"\0").as_bytes())?,)+_lib:lib})
                }
            }
        }
    }
}
api! {
    fido_init(c_int);
    fido_dev_new()->Handle;
    fido_dev_free(*mut Handle);
    fido_dev_open(Handle,Text)->c_int;
    fido_dev_close(Handle)->c_int;
    fido_dev_is_fido2(Handle)->bool;
    fido_dev_has_pin(Handle)->bool;
    fido_dev_set_timeout(Handle,c_int)->c_int;
    fido_dev_make_cred(Handle,Handle,Text)->c_int;
    fido_dev_get_assert(Handle,Handle,Text)->c_int;
    fido_cbor_info_new()->Handle;
    fido_cbor_info_free(*mut Handle);
    fido_dev_get_cbor_info(Handle,Handle)->c_int;
    fido_cbor_info_extensions_len(Handle)->usize;
    fido_cbor_info_extensions_ptr(Handle)->*const Text;
    fido_cred_new()->Handle;
    fido_cred_free(*mut Handle);
    fido_cred_set_type(Handle,c_int)->c_int;
    fido_cred_set_rp(Handle,Text,Text)->c_int;
    fido_cred_set_user(Handle,Bytes,usize,Text,Text,Text)->c_int;
    fido_cred_set_clientdata_hash(Handle,Bytes,usize)->c_int;
    fido_cred_set_extensions(Handle,c_int)->c_int;
    fido_cred_exclude(Handle,Bytes,usize)->c_int;
    fido_cred_authdata_raw_ptr(Handle)->Bytes;
    fido_cred_authdata_raw_len(Handle)->usize;
    fido_assert_new()->Handle;
    fido_assert_free(*mut Handle);
    fido_assert_set_clientdata_hash(Handle,Bytes,usize)->c_int;
    fido_assert_set_rp(Handle,Text)->c_int;
    fido_assert_allow_cred(Handle,Bytes,usize)->c_int;
    fido_assert_set_up(Handle,c_int)->c_int;
    fido_assert_set_extensions(Handle,c_int)->c_int;
    fido_assert_set_hmac_salt(Handle,Bytes,usize)->c_int;
    fido_assert_count(Handle)->usize;
    fido_assert_id_len(Handle,usize)->usize;
    fido_assert_id_ptr(Handle,usize)->Bytes;
    fido_assert_authdata_raw_len(Handle,usize)->usize;
    fido_assert_authdata_raw_ptr(Handle,usize)->Bytes;
    fido_assert_sig_len(Handle,usize)->usize;
    fido_assert_sig_ptr(Handle,usize)->Bytes;
    fido_assert_hmac_secret_len(Handle,usize)->usize;
    fido_assert_hmac_secret_ptr(Handle,usize)->Bytes;
}

fn check(code: i32) -> Result<()> {
    match code {
        0 => Ok(()),
        0x31 => bail!("Incorrect FIDO2 PIN · no automatic retry"),
        0x32 | 0x34 => bail!("FIDO2 PIN locked"),
        0x19 => bail!("Key already enrolled. Use reuse=<id> or a different key"),
        _ => bail!("FIDO2 operation failed ({code})"),
    }
}
pub(super) struct Usb {
    api: Arc<Api>,
    dev: Handle,
    opened: bool,
}
// SAFETY: Single owner of the opaque libfido2 device. Every operation requires
// exclusive access through the device mutex. No borrowed pointers survive calls.
unsafe impl Send for Usb {}
impl Drop for Usb {
    fn drop(&mut self) {
        // SAFETY: Owned live device, closed if opened and freed exactly once.
        unsafe {
            if self.opened {
                (self.api.fido_dev_close)(self.dev);
            }
            (self.api.fido_dev_free)(&mut self.dev)
        }
    }
}

struct Request(Handle, unsafe extern "C" fn(*mut Handle));
impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: The paired destructor releases this request and its nested buffers.
        unsafe { (self.1)(&mut self.0) }
    }
}

unsafe fn copy(ptr: Bytes, len: usize, max: usize) -> Result<Vec<u8>> {
    ensure!(
        !ptr.is_null() && (1..=max).contains(&len),
        "Missing or invalid FIDO2 response"
    );
    // SAFETY: Caller pairs pointer and length from the same live request.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
}

pub(super) fn discover(paths: &[std::ffi::CString]) -> Result<Vec<Usb>> {
    let api = Arc::new(Api::load()?);
    let mut devices = Vec::new();
    for path in paths {
        // SAFETY: Paths are NUL-terminated verified hidraw paths, and all operations
        // use only the owned device initialized by this same library.
        unsafe {
            (api.fido_init)(2); // FIDO_DISABLE_U2F_FALLBACK
            let dev = (api.fido_dev_new)();
            ensure!(!dev.is_null(), "Cannot allocate FIDO2 device");
            let mut usb = Usb {
                api: api.clone(),
                dev,
                opened: false,
            };
            check((api.fido_dev_set_timeout)(dev, 1200))?;
            if (api.fido_dev_open)(dev, path.as_ptr()) != 0 {
                continue;
            }
            usb.opened = true;
            if (api.fido_dev_is_fido2)(dev) && (api.fido_dev_has_pin)(dev) {
                check((api.fido_dev_set_timeout)(dev, 45000))?;
                devices.push(usb);
            }
        }
    }
    Ok(devices)
}

impl Usb {
    fn creation_prf(&self) -> Result<Option<&MakePrf>> {
        let a = &self.api;
        let Some(mc) = &a.mc else { return Ok(None) };
        // SAFETY: Owned device and matching libfido2 allocation. The extension
        // array and its NUL-terminated strings live until info is freed.
        unsafe {
            let info = (a.fido_cbor_info_new)();
            ensure!(!info.is_null(), "FIDO2 info allocation failed");
            let _info = Request(info, a.fido_cbor_info_free);
            check((a.fido_dev_get_cbor_info)(self.dev, info))?;
            let len = (a.fido_cbor_info_extensions_len)(info);
            let ptr = (a.fido_cbor_info_extensions_ptr)(info);
            ensure!(
                len <= 128 && (len == 0 || !ptr.is_null()),
                "Invalid extension list"
            );
            for i in 0..len {
                let name = *ptr.add(i);
                ensure!(!name.is_null(), "Invalid extension");
                if CStr::from_ptr(name) == c"hmac-secret-mc" {
                    return Ok(Some(mc));
                }
            }
            Ok(None)
        }
    }
    pub(super) fn register(
        &mut self,
        pin: &CStr,
        client: &[u8],
        user: &[u8; 32],
        exclude: &[Vec<u8>],
        input: &[u8; 32],
    ) -> Result<Registration> {
        let a = &self.api;
        let hash = Sha256::digest(client);
        // SAFETY: The request owns its buffers, all inputs remain live, pin and strings
        // are terminated. Data copied before Request frees the credential.
        unsafe {
            (a.fido_init)(2);
            let c = (a.fido_cred_new)();
            ensure!(!c.is_null(), "FIDO2 allocation failed");
            let _request = Request(c, a.fido_cred_free);
            check((a.fido_cred_set_type)(c, -7))?;
            check((a.fido_cred_set_rp)(
                c,
                c"rustik.invalid".as_ptr(),
                c"Rustik IRC".as_ptr(),
            ))?;
            check((a.fido_cred_set_clientdata_hash)(c, hash.as_ptr(), 32))?;
            check((a.fido_cred_set_user)(
                c,
                user.as_ptr(),
                32,
                c"Rustik".as_ptr(),
                c"Rustik IRC client".as_ptr(),
                null(),
            ))?;
            let mc = self.creation_prf()?;
            const HMAC_SECRET: c_int = 0x01;
            const HMAC_SECRET_MC: c_int = 0x20;
            let flags = if mc.is_some() {
                HMAC_SECRET | HMAC_SECRET_MC
            } else {
                HMAC_SECRET
            };
            check((a.fido_cred_set_extensions)(c, flags))?;
            let salt = ctap_salt(input);
            if let Some(mc) = mc {
                check((mc.set_salt)(c, salt.as_ptr(), salt.len()))?;
            }
            for id in exclude {
                check((a.fido_cred_exclude)(c, id.as_ptr(), id.len()))?;
            }
            check((a.fido_dev_make_cred)(self.dev, c, pin.as_ptr()))?;
            let data = copy(
                (a.fido_cred_authdata_raw_ptr)(c),
                (a.fido_cred_authdata_raw_len)(c),
                MAX_AUTH,
            )?;
            let prf = if let Some(mc) = mc {
                Some(Zeroizing::new(copy(
                    (mc.secret_ptr)(c),
                    (mc.secret_len)(c),
                    32,
                )?))
            } else {
                None
            };
            Ok(Registration { data, prf })
        }
    }
    pub(super) fn assertion(
        &mut self,
        pin: &CStr,
        client: &[u8],
        cred: &Credential,
        input: &[u8; 32],
    ) -> Result<Assertion> {
        let a = &self.api;
        let hash = Sha256::digest(client);
        let salt = ctap_salt(input);
        // SAFETY: All input slices and strings are live throughout. Only index zero
        // of exactly one statement is read, before the assertion destructor runs.
        unsafe {
            (a.fido_init)(2);
            let r = (a.fido_assert_new)();
            ensure!(!r.is_null(), "FIDO2 allocation failed");
            let _request = Request(r, a.fido_assert_free);
            check((a.fido_assert_set_rp)(r, c"rustik.invalid".as_ptr()))?;
            check((a.fido_assert_set_clientdata_hash)(r, hash.as_ptr(), 32))?;
            check((a.fido_assert_allow_cred)(
                r,
                cred.id.as_ptr(),
                cred.id.len(),
            ))?;
            check((a.fido_assert_set_up)(r, 2))?;
            check((a.fido_assert_set_extensions)(r, 1))?;
            check((a.fido_assert_set_hmac_salt)(r, salt.as_ptr(), 32))?;
            check((a.fido_dev_get_assert)(self.dev, r, pin.as_ptr()))?;
            ensure!((a.fido_assert_count)(r) == 1, "Expected one assertion");
            // CTAP permits omission only for a singleton allow list. The signature
            // is always checked against that credential's pinned ES256 key.
            let id = match (a.fido_assert_id_len)(r, 0) {
                0 => cred.id.clone(),
                n => copy((a.fido_assert_id_ptr)(r, 0), n, 1023)?,
            };
            Ok(Assertion {
                id,
                data: copy(
                    (a.fido_assert_authdata_raw_ptr)(r, 0),
                    (a.fido_assert_authdata_raw_len)(r, 0),
                    MAX_AUTH,
                )?,
                signature: copy(
                    (a.fido_assert_sig_ptr)(r, 0),
                    (a.fido_assert_sig_len)(r, 0),
                    72,
                )?,
                prf: Zeroizing::new(copy(
                    (a.fido_assert_hmac_secret_ptr)(r, 0),
                    (a.fido_assert_hmac_secret_len)(r, 0),
                    32,
                )?),
            })
        }
    }
}

#[test]
#[ignore = "requires the system libfido2 runtime"]
fn runtime_abi() -> Result<()> {
    assert!(discover(&[std::ffi::CString::new("/dev/rustik-no-such-device")?])?.is_empty());
    Ok(())
}
