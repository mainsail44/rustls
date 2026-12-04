use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::{fs, thread};

use openssl::ssl::{SslAcceptor, SslConnector, SslFiletype, SslMethod};
use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{CryptoProvider, Identity};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, Connection, RootCertStore, ServerConfig, VecInput};
use rustls_aws_lc_rs as provider;
use rustls_aws_lc_rs::kx_group::{SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768};
use rustls_util::complete_io;

use crate::utils::verify_openssl3_available;

#[test]
fn rustls_server_with_x25519mlkem768() {
    test_rustls_server(X25519MLKEM768, "X25519MLKEM768");
}

#[test]
fn rustls_server_with_secp256r1mlkem768() {
    test_rustls_server(SECP256R1MLKEM768, "SecP256r1MLKEM768");
}

#[test]
fn rustls_server_with_secp384r1mlkem1024() {
    test_rustls_server(SECP384R1MLKEM1024, "SecP384r1MLKEM1024");
}

#[test]
fn rustls_client_with_x25519mlkem768() {
    test_rustls_client(X25519MLKEM768, "X25519MLKEM768");
}

#[test]
fn rustls_client_with_secp256r1mlkem768() {
    test_rustls_client(SECP256R1MLKEM768, "SecP256r1MLKEM768");
}

#[test]
fn rustls_client_with_secp384r1mlkem1024() {
    test_rustls_client(SECP384R1MLKEM1024, "SecP384r1MLKEM1024");
}

/// OpenSSL client, rustls server; both offer only `group`.
fn test_rustls_server(group: &'static dyn SupportedKxGroup, openssl_name: &str) {
    verify_openssl3_available();

    let message = "Hello from rustls!\n";

    let listener = TcpListener::bind(("localhost", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = thread::spawn(move || {
        let config = Arc::new(server_config(group));
        let mut server = Connection::new(config).unwrap();
        let (mut tcp_stream, _addr) = listener.accept().unwrap();
        let mut input = VecInput::default();
        let mut output = Vec::new();
        let mut received_plaintext = Vec::new();
        complete_io(
            &mut tcp_stream,
            &mut input,
            &mut received_plaintext,
            &mut output,
            &mut server,
        )
        .unwrap();

        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(group.name())
        );

        server
            .write(message.as_bytes().into(), &mut output)
            .unwrap();
        server
            .send_close_notify(&mut output)
            .unwrap();
        complete_io(
            &mut tcp_stream,
            &mut input,
            &mut received_plaintext,
            &mut output,
            &mut server,
        )
        .unwrap();
        tcp_stream.flush().unwrap();
    });

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector
        .set_ca_file(CA_PEM_FILE)
        .unwrap();
    connector
        .set_groups_list(openssl_name)
        .unwrap();
    let connector = connector.build();

    let stream = TcpStream::connect(("localhost", port)).unwrap();
    let mut stream = connector
        .connect("testserver.com", stream)
        .unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    assert_eq!(buf, message);

    server_thread.join().unwrap();
}

/// rustls client, OpenSSL server; both offer only `group`.
fn test_rustls_client(group: &'static dyn SupportedKxGroup, openssl_name: &str) {
    verify_openssl3_available();

    let message = "Hello from rustls!\n";

    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_groups_list(openssl_name)
        .unwrap();
    acceptor
        .set_private_key_file(PRIV_KEY_FILE, SslFiletype::PEM)
        .unwrap();
    acceptor
        .set_certificate_chain_file(CERT_CHAIN_FILE)
        .unwrap();
    acceptor.check_private_key().unwrap();
    let acceptor = acceptor.build();

    let listener = TcpListener::bind(("localhost", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = thread::spawn(move || {
        let (stream, _addr) = listener.accept().unwrap();
        let mut stream = acceptor.accept(stream).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, message);
    });

    let config = Arc::new(
        ClientConfig::builder(provider_with(group).into())
            .with_root_certificates(root_ca())
            .with_no_client_auth()
            .unwrap(),
    );
    let server_name = ServerName::try_from("testserver.com").unwrap();
    let mut tcp_stream = TcpStream::connect(("localhost", port)).unwrap();
    let mut output = Vec::new();
    let mut client = config
        .connect(server_name)
        .build(&mut output)
        .unwrap();
    let mut input = VecInput::default();
    let mut received_plaintext = Vec::new();
    complete_io(
        &mut tcp_stream,
        &mut input,
        &mut received_plaintext,
        &mut output,
        &mut client,
    )
    .unwrap();

    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(group.name())
    );

    client
        .write(message.as_bytes().into(), &mut output)
        .unwrap();
    client
        .send_close_notify(&mut output)
        .unwrap();
    tcp_stream.write_all(&output).unwrap();
    tcp_stream.flush().unwrap();

    server_thread.join().unwrap();
}

fn provider_with(group: &'static dyn SupportedKxGroup) -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![group].into(),
        ..provider::DEFAULT_PROVIDER
    }
}

fn server_config(group: &'static dyn SupportedKxGroup) -> ServerConfig {
    ServerConfig::builder(provider_with(group).into())
        .with_no_client_auth()
        .with_single_cert(
            Arc::new(Identity::from_cert_chain(load_certs()).unwrap()),
            load_private_key(),
        )
        .unwrap()
}

fn root_ca() -> RootCertStore {
    let mut res = RootCertStore::empty();
    res.add_parsable_certificates([CertificateDer::from(fs::read(CA_FILE).unwrap())]);
    res
}

fn load_certs() -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(CERT_CHAIN_FILE)
        .unwrap()
        .map(|c| c.unwrap())
        .collect()
}

fn load_private_key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(PRIV_KEY_FILE).unwrap()
}

const CERT_CHAIN_FILE: &str = "../test-ca/rsa-2048/end.fullchain";
const PRIV_KEY_FILE: &str = "../test-ca/rsa-2048/end.key";
const CA_FILE: &str = "../test-ca/rsa-2048/ca.der";
const CA_PEM_FILE: &str = "../test-ca/rsa-2048/ca.cert";
