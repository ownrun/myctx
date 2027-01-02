use myctx_test_database::new_data_key;
use myctx_types::MailSubject;

use super::*;

fn message() -> anyhow::Result<MailToSend> {
    let from = MailAddress::try_new("alice@example.com")?;
    Ok(MailToSend {
        route: MailRoute {
            account: ConnectedAccountUuid::now_v7(),
            setup: MailSetupUuid::now_v7(),
            host: "outgoing.example.com".into(),
            port: 465,
            from: from.clone(),
        },
        preview: MailPreview {
            from,
            to: vec![MailAddress::try_new("bob@example.com")?],
            cc: vec![MailAddress::try_new("copy@example.com")?],
            subject: Some(MailSubject::try_new("Lunch")?),
            text: RecordText::try_entered("Yes.\n.\n")?,
        },
        message: "From: alice@example.com\r\nTo: bob@example.com\r\nCc: copy@example.com\r\nSubject: Lunch\r\n\r\nYes.\r\n.\r\n".parse()?,
        saved_keys: Vec::new(),
    })
}

#[test]
fn only_the_identical_route_and_seen_message_can_be_claimed() -> anyhow::Result<()> {
    let keys = Keys::from(new_data_key()?.1);
    let mail = message()?;
    let id = MailChangeUuid::now_v7();
    let sealed = seal(&keys, id, &mail)?;
    assert!(
        keys.open_mail_change(MailChangeUuid::now_v7(), &sealed)
            .is_err()
    );
    let json = keys.open_mail_change(id, &sealed)?;
    let saved: MailToSend = serde_json::from_slice(json.expose())?;
    assert_eq!(saved.message, mail.message);
    assert_eq!(saved.preview.text, mail.preview.text);
    assert_eq!(saved.preview.to, mail.preview.to);
    assert_eq!(saved.preview.cc, mail.preview.cc);
    let seen = Sha256Hex::try_from_bytes(Sha256::digest(sealed.as_bytes()).into())?;
    let request = Pending {
        mail: saved,
        sealed,
        seen: seen.clone(),
    };
    let mut route = mail.route;
    request.check(&route, &seen)?;
    assert!(
        request
            .check(&route, &Sha256Hex::try_from_bytes([0; 32])?)
            .is_err()
    );
    route.host = "another.example.com".into();
    assert!(request.check(&route, &seen).is_err());
    route.host = "outgoing.example.com".into();
    route.port = 466;
    assert!(request.check(&route, &seen).is_err());
    route.port = 465;
    route.from = MailAddress::try_new("carol@example.com")?;
    assert!(request.check(&route, &seen).is_err());
    route.from = mail.preview.from;
    route.setup = MailSetupUuid::now_v7();
    assert!(request.check(&route, &seen).is_err());
    route.setup = request.mail.route.setup;
    route.account = ConnectedAccountUuid::now_v7();
    assert!(request.check(&route, &seen).is_err());
    Ok(())
}
