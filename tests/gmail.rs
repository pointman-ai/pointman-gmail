//! The extension's commands under a stand-in node, against a fake Google (tests/common): sign-ins that come back by
//! redirect with PKCE, reads across every account that say which they used, writes that stop rather than pick an
//! account, and mail sent when asked. No real Google is called: the extension is pointed at the fake through
//! GOOGLE_GMAIL_BASE and GOOGLE_OAUTH_BASE. A hosted Pointman's shared client and its broker are the stand-in node's
//! fakes (`hosted`); every other node here is a self-hosted one's, whose core has no shared client.

mod common;

use std::sync::{Arc, Mutex};

use common::{Fake, ALL_SCOPES, CLIENT_ID, CLIENT_SECRET, CODE, HOME_REFRESH, NEW_REFRESH, WORK_REFRESH};
use pointman_extension::protocol::{
    oauth_token_request::Grant, OauthSharedClientRequest, OauthSharedClientResponse, OauthTokenRequest,
    OauthTokenResponse,
};
use pointman_extension::testing::StandIn;
use pointman_extension::HostError;
use serde_json::{json, Value};

/// Core's own /oauth/callback: a self-hosted Pointman's sign-ins come back to it.
const REDIRECT: &str = "https://board.example.com/oauth/callback";
/// The shared client's: the cloud's callback, which sends the browser on to the workspace's core.
const CLOUD: &str = "https://api.pointman.ai/v1/oauth/google/callback";
const SHARED_ID: &str = "999-pointman.apps.googleusercontent.com";
/// Refresh tokens core's broker gave: one that works (work's), one Google revoked, one while the cloud is down.
const SHARED_REFRESH: &str = "1//0gSHAREDrefreshTOKENfrom-core";
const GONE_REFRESH: &str = "1//0gGONErefreshTOKENrevoked-at-google";
const LATER_REFRESH: &str = "1//0gLATERrefreshTOKENcloud-is-down";

/// The stand-in node, not started yet.
fn stand_in(fake: &Fake, settings: Value, secrets: Vec<(&str, String)>) -> StandIn {
    StandIn::new(env!("CARGO_MANIFEST_DIR"))
        .binary(env!("CARGO_BIN_EXE_gmail"))
        .secrets(secrets)
        .settings(settings)
        .env("GOOGLE_GMAIL_BASE", &fake.url)
        .env("GOOGLE_OAUTH_BASE", &fake.url)
}

/// A self-hosted Pointman's node: core has no shared client (its 404), so the extension uses gmail.client.
fn node_with(fake: &Fake, settings: Value, secrets: Vec<(&str, String)>) -> StandIn {
    stand_in(fake, settings, secrets)
        .on(|_: OauthSharedClientRequest| Ok(OauthSharedClientResponse { shared: false, ..Default::default() }))
        .start()
        .unwrap()
}

/// A hosted Pointman's node: core's shared client, and its broker, which exchanges a sign-in's code sent to the cloud's
/// callback and refreshes the tokens it gave, an access token the fake Google takes being work's. The verifier the
/// exchange came with is kept, to check against the link's challenge.
fn hosted(fake: &Fake, secrets: Vec<(&str, String)>) -> (StandIn, Arc<Mutex<String>>) {
    let verifier = Arc::new(Mutex::new(String::new()));
    let (seen, google) = (verifier.clone(), fake.clone());
    let node = stand_in(fake, json!({}), secrets)
        .on(|_: OauthSharedClientRequest| {
            Ok(OauthSharedClientResponse {
                shared: true,
                client_id: SHARED_ID.into(),
                redirect_uri: CLOUD.into(),
                ..Default::default()
            })
        })
        .on(move |r: OauthTokenRequest| match r.grant {
            Some(Grant::Code(c)) if c.code == CODE && c.redirect_uri == CLOUD => {
                *seen.lock().unwrap() = c.verifier.clone();
                Ok(OauthTokenResponse {
                    access_token: "at-shared-new".into(),
                    expires_in: 3599,
                    token_type: "Bearer".into(),
                    scope: ALL_SCOPES.into(),
                    refresh_token: Some(SHARED_REFRESH.into()),
                    id_token: Some("x.y.z".into()),
                    ..Default::default()
                })
            }
            Some(Grant::RefreshToken(t)) if t == SHARED_REFRESH => {
                google.state().tokens.insert("at-shared-work".into(), "work".into());
                Ok(OauthTokenResponse {
                    access_token: "at-shared-work".into(),
                    expires_in: 3599,
                    token_type: "Bearer".into(),
                    scope: ALL_SCOPES.into(),
                    ..Default::default()
                })
            }
            Some(Grant::RefreshToken(t)) if t == LATER_REFRESH => {
                Err(HostError::with_code("api.pointman.ai didn't answer", "upstream").into())
            }
            _ => Err(HostError::with_code("Bad Request", "invalid_grant").into()),
        })
        .start()
        .unwrap();
    (node, verifier)
}

/// Whether the extension asked the node for gmail.client.
fn read_the_client(node: &StandIn) -> bool {
    node.asked().iter().any(|(m, p)| m == "secret.get" && p.to_string().contains("gmail.client"))
}

fn client() -> (&'static str, String) {
    ("gmail.client", format!("{CLIENT_ID} {CLIENT_SECRET}"))
}

/// Two accounts signed in, work and home.
fn both(fake: &Fake) -> StandIn {
    node_with(
        fake,
        json!({}),
        vec![client(), ("gmail.work", WORK_REFRESH.to_string()), ("gmail.home", HOME_REFRESH.to_string())],
    )
}

fn query_of(url: &str, key: &str) -> String {
    let query = url.split_once('?').map(|(_, q)| q).unwrap_or_default();
    query.split('&').find_map(|kv| kv.strip_prefix(&format!("{key}="))).unwrap_or_default().to_string()
}

fn sign_in(node: &StandIn, session: &str, label: &str) -> Result<Value, pointman_extension::testing::Failed> {
    sign_in_to(node, session, label, REDIRECT)
}

/// A sign-in the node sends back to `redirect`.
fn sign_in_to(
    node: &StandIn,
    session: &str,
    label: &str,
    redirect: &str,
) -> Result<Value, pointman_extension::testing::Failed> {
    node.call(
        "credentials.sign_in",
        json!({"form": "account", "label": label, "person": {"id": "mem_1", "name": "james"},
            "session": {"id": session}, "redirectUri": redirect}),
    )
}

#[test]
fn a_sign_in_comes_back_by_redirect_and_is_exchanged_with_its_pkce_verifier() {
    let fake = Fake::start();
    let node = node_with(&fake, json!({}), vec![client()]);
    let started = sign_in(&node, "sgn_1", "work").unwrap();
    let url = started["url"].as_str().unwrap();
    assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"), "{url}");
    assert_eq!(query_of(url, "client_id"), CLIENT_ID);
    assert_eq!(query_of(url, "redirect_uri"), "https%3A%2F%2Fboard.example.com%2Foauth%2Fcallback");
    assert_eq!(query_of(url, "access_type"), "offline");
    assert_eq!(query_of(url, "code_challenge_method"), "S256");
    let scope = query_of(url, "scope");
    for s in ["openid", "email", "gmail.modify", "gmail.send"] {
        assert!(scope.contains(s), "{s} in {scope}");
    }
    assert!(!scope.contains("calendar"), "Gmail only: {scope}");
    assert!(query_of(url, "prompt").contains("consent"));
    let state = started["state"].as_str().unwrap();
    assert!((16..=128).contains(&state.len()), "core takes 16 to 128 characters: {state}");
    assert!(state.chars().all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c)), "{state}");
    assert_eq!(query_of(url, "state"), state);
    // proto's JSON leaves a false out
    assert!(!started["waits"].as_bool().unwrap_or(false), "a redirect sign-in doesn't wait: {started}");
    assert!(started.get("code").is_none(), "nothing to show or paste");

    // core's callback gives the node Google's code: exchanged with the verifier whose challenge was in the link
    {
        let mut s = fake.state();
        s.challenge = query_of(url, "code_challenge");
        s.redirect = REDIRECT.into();
    }
    let got =
        node.call("credentials.code", json!({"form": "account", "session": {"id": "sgn_1"}, "code": CODE})).unwrap();
    assert_eq!(got["value"], NEW_REFRESH, "the vault's value is the refresh token alone");
    let exchange = fake
        .requests()
        .into_iter()
        .find(|r| r.form.get("grant_type").map(String::as_str) == Some("authorization_code"));
    let exchange = exchange.expect("the code was exchanged");
    assert_eq!(exchange.form["redirect_uri"], REDIRECT, "with the same redirect");
    assert_eq!(exchange.form["code"], CODE);

    // used once: the sign-in is over
    let e = node
        .call("credentials.code", json!({"form": "account", "session": {"id": "sgn_1"}, "code": CODE}))
        .unwrap_err();
    assert!(e.message.contains("ended"), "{e:?}");

    // nothing about the code, the verifier or the token in its log
    let log = node.log();
    for secret in [CODE, NEW_REFRESH, CLIENT_SECRET, exchange.form["code_verifier"].as_str()] {
        assert!(!log.contains(secret), "{secret} in the log: {log}");
    }
}

#[test]
fn a_code_with_another_verifier_or_redirect_is_refused() {
    let fake = Fake::start();
    let node = node_with(&fake, json!({}), vec![client()]);
    sign_in(&node, "sgn_1", "work").unwrap();
    // the fake expects another sign-in's challenge: Google says invalid_grant
    {
        let mut s = fake.state();
        s.challenge = "not-this-one".into();
        s.redirect = REDIRECT.into();
    }
    let e = node
        .call("credentials.code", json!({"form": "account", "session": {"id": "sgn_1"}, "code": CODE}))
        .unwrap_err();
    assert!(e.message.contains("start the sign-in again"), "{e:?}");
    assert!(!e.message.contains(CODE), "the code isn't in the error");
    // a session it never started
    let e = node
        .call("credentials.code", json!({"form": "account", "session": {"id": "sgn_9"}, "code": CODE}))
        .unwrap_err();
    assert!(e.message.contains("ended"), "{e:?}");
}

#[test]
fn a_token_answer_that_isnt_json_is_left_out_of_the_error() {
    // a cut-off answer and an error page, each holding tokens: a sign-in's exchange and a refresh say neither
    let leaked = "ya29.LEAKEDaccessTOKENfor-the-tests";
    let answers = [
        (200, format!(r#"{{"access_token": "{leaked}", "refresh_token": "{NEW_REFRESH}", "expires_in": 35"#)),
        (502, format!("<html><body>upstream: {leaked} {NEW_REFRESH}</body></html>")),
    ];
    for (status, body) in answers {
        let fake = Fake::start();
        fake.state().garbled = Some((status, body));
        let node = node_with(&fake, json!({}), vec![client(), ("gmail.work", WORK_REFRESH.to_string())]);
        sign_in(&node, "sgn_1", "work").unwrap();
        let exchange = node
            .call("credentials.code", json!({"form": "account", "session": {"id": "sgn_1"}, "code": CODE}))
            .unwrap_err();
        let refresh = node.run("gmail.search", json!({"query": "x", "account": "work"})).unwrap_err();
        for e in [exchange.message, refresh.message] {
            assert!(e.contains(&format!("Google said {status}")) && e.contains("left out"), "{e}");
            for secret in [leaked, NEW_REFRESH, WORK_REFRESH, CODE] {
                assert!(!e.contains(secret), "{secret} in the error: {e}");
            }
        }
        let log = node.log();
        assert!(!log.contains(leaked) && !log.contains(NEW_REFRESH), "a token in the log: {log}");
    }
}

#[test]
fn a_sign_in_that_leaves_out_a_scope_is_refused() {
    let fake = Fake::start();
    let node = node_with(&fake, json!({}), vec![client()]);
    let url = sign_in(&node, "sgn_1", "home").unwrap()["url"].as_str().unwrap().to_string();
    {
        let mut s = fake.state();
        s.challenge = query_of(&url, "code_challenge");
        s.redirect = REDIRECT.into();
        s.granted = "openid https://www.googleapis.com/auth/gmail.modify".into();
    }
    let e = node
        .call("credentials.code", json!({"form": "account", "session": {"id": "sgn_1"}, "code": CODE}))
        .unwrap_err();
    assert!(e.message.contains("gmail.send") && e.message.contains("sign home in again"), "{e:?}");
}

#[test]
fn a_sign_in_needs_a_redirect_the_client_and_a_label_thats_not_the_clients() {
    let fake = Fake::start();
    let node = node_with(&fake, json!({}), vec![client()]);
    // an older node sends no redirect
    let e = node
        .call("credentials.sign_in", json!({"form": "account", "label": "work", "session": {"id": "sgn_1"}}))
        .unwrap_err();
    assert!(e.message.contains("pointman upgrade"), "{e:?}");
    // the field's own name is read too
    let ok = node.call(
        "credentials.sign_in",
        json!({"form": "account", "label": "work", "session": {"id": "sgn_2"}, "redirect_uri": REDIRECT}),
    );
    assert!(ok.is_ok(), "{ok:?}");
    let e = sign_in(&node, "sgn_3", "client").unwrap_err();
    assert!(e.message.contains("gmail.client"), "{e:?}");
    let e = node
        .call("credentials.sign_in", json!({"form": "client", "session": {"id": "sgn_4"}, "redirectUri": REDIRECT}))
        .unwrap_err();
    assert!(e.message.contains("/gmail client"), "{e:?}");

    let bare = node_with(&fake, json!({}), vec![]);
    let e = sign_in(&bare, "sgn_1", "work").unwrap_err();
    assert!(e.message.contains("/gmail client"), "{e:?}");
    assert!(fake.requests().is_empty(), "no call to Google: {:?}", fake.requests());
}

#[test]
fn a_hosted_pointman_signs_in_with_its_shared_client_and_never_reads_gmail_client() {
    let fake = Fake::start();
    // gmail.client is in the vault too: the shared client is used all the same
    let (node, verifier) = hosted(&fake, vec![client()]);
    let started = sign_in_to(&node, "sgn_1", "work", CLOUD).unwrap();
    let url = started["url"].as_str().unwrap();
    assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"), "{url}");
    assert_eq!(query_of(url, "client_id"), SHARED_ID);
    assert_eq!(query_of(url, "redirect_uri"), "https%3A%2F%2Fapi.pointman.ai%2Fv1%2Foauth%2Fgoogle%2Fcallback");
    assert_eq!(query_of(url, "state"), started["state"].as_str().unwrap(), "the extension still makes the state");

    // core's broker exchanges the code, with the verifier whose challenge the link sent, and the cloud's callback
    let got =
        node.call("credentials.code", json!({"form": "account", "session": {"id": "sgn_1"}, "code": CODE})).unwrap();
    assert_eq!(got["value"], format!("shared:{SHARED_REFRESH}"), "the vault's value says the shared client gave it");
    let verifier = verifier.lock().unwrap().clone();
    assert_eq!(gmail::signin::challenge(&verifier), query_of(url, "code_challenge"));
    assert!(fake.requests().is_empty(), "Google's token endpoint isn't called: {:?}", fake.requests());
    assert!(!read_the_client(&node), "gmail.client isn't read: {:?}", node.asked());

    let log = node.log();
    for secret in [CODE, SHARED_REFRESH, verifier.as_str()] {
        assert!(!log.contains(secret), "{secret} in the log: {log}");
    }
}

#[test]
fn an_account_the_shared_client_signed_in_refreshes_through_core() {
    let fake = Fake::start();
    let (node, _) = hosted(&fake, vec![("gmail.work", format!("shared:{SHARED_REFRESH}"))]);
    let done = node.run("gmail.search", json!({"query": "in:inbox"})).unwrap();
    assert_eq!(done.result["accounts"], json!(["work"]), "{}", done.result);
    assert_eq!(done.result["messages"][0]["id"], "w1", "{}", done.result);
    let asked: Vec<Value> = node.asked().into_iter().filter(|(m, _)| m == "oauth.token").map(|(_, p)| p).collect();
    assert_eq!(asked, [json!({"provider": "google", "refreshToken": SHARED_REFRESH})], "the token alone, no prefix");
    assert!(fake.requests().iter().all(|r| r.path != "/token"), "Google's token endpoint isn't called");
    assert!(!read_the_client(&node), "gmail.client isn't read");
}

#[test]
fn core_refusing_a_shared_refresh_says_what_to_do() {
    let fake = Fake::start();
    let (node, _) = hosted(
        &fake,
        vec![("gmail.work", format!("shared:{GONE_REFRESH}")), ("gmail.home", format!("shared:{LATER_REFRESH}"))],
    );
    let e = node.run("gmail.search", json!({"query": "in:inbox"})).unwrap_err();
    assert!(e.message.contains("invalid_grant") && e.message.contains("/gmail add work"), "sign in again: {e:?}");
    assert!(e.message.contains("didn't answer") && e.message.contains("kept"), "try later: {e:?}");
    for token in [GONE_REFRESH, LATER_REFRESH] {
        assert!(!e.message.contains(token), "{token} in the error: {e:?}");
    }
}

#[test]
fn a_sign_in_stops_rather_than_fall_back_to_another_client() {
    let fake = Fake::start();
    // the node's redirect isn't the shared client's: refused, and gmail.client isn't used instead
    let (node, _) = hosted(&fake, vec![client()]);
    let e = sign_in_to(&node, "sgn_1", "work", REDIRECT).unwrap_err();
    assert!(e.message.contains("stops") && e.message.contains(CLOUD), "{e:?}");
    assert!(!read_the_client(&node), "gmail.client isn't read");

    // core can't say whether it has one: refused too
    let unsure = stand_in(&fake, json!({}), vec![client()])
        .on(|_: OauthSharedClientRequest| -> anyhow::Result<OauthSharedClientResponse> {
            Err(HostError::with_code("core didn't answer", "upstream").into())
        })
        .start()
        .unwrap();
    let e = sign_in(&unsure, "sgn_1", "work").unwrap_err();
    assert!(e.message.contains("stops") && e.message.contains("core didn't answer"), "{e:?}");
    assert!(!read_the_client(&unsure), "gmail.client isn't read");

    // a code core's broker won't take: start again
    let (node, _) = hosted(&fake, vec![]);
    sign_in_to(&node, "sgn_2", "work", CLOUD).unwrap();
    let used = json!({"form": "account", "session": {"id": "sgn_2"}, "code": "4/0AusedALREADY"});
    let e = node.call("credentials.code", used).unwrap_err();
    assert!(e.message.contains("start the sign-in again") && !e.message.contains("4/0Aused"), "{e:?}");
    assert!(fake.requests().is_empty(), "Google is never called: {:?}", fake.requests());
}

#[test]
fn accounts_say_each_address_and_whether_its_sign_in_works() {
    let fake = Fake::start();
    fake.state().revoked.push(HOME_REFRESH.into());
    let node = node_with(
        &fake,
        json!({"account": "work"}),
        vec![client(), ("gmail.work", WORK_REFRESH.to_string()), ("gmail.home", HOME_REFRESH.to_string())],
    );
    let done = node.run("gmail.accounts", json!({})).unwrap();
    let accounts = done.result["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 2, "the client isn't an account: {accounts:?}");
    let home = &accounts[0];
    // proto's JSON leaves a false out
    assert_eq!((home["label"].as_str(), home["works"].as_bool().unwrap_or(false)), (Some("home"), false));
    assert!(home["error"].as_str().unwrap().contains("/gmail add home"), "{home}");
    let work = &accounts[1];
    assert_eq!(work["email"], "james@work.example.com");
    assert_eq!((work["works"].as_bool(), work["chosen"].as_bool()), (Some(true), Some(true)));
    let text = done.result["text"].as_str().unwrap();
    assert!(text.contains("work (james@work.example.com)") && text.contains("home (not working"), "{text}");
    assert!(!text.contains(HOME_REFRESH) && !text.contains(WORK_REFRESH));
}

#[test]
fn a_read_with_several_accounts_asks_them_all_and_says_which_it_used() {
    let fake = Fake::start();
    let node = both(&fake);
    let done = node.run("gmail.search", json!({"query": "in:inbox"})).unwrap();
    let r = &done.result;
    assert_eq!(r["accounts"], json!(["home", "work"]));
    let found: Vec<(String, String)> = r["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["account"].as_str().unwrap().to_string(), m["id"].as_str().unwrap().to_string()))
        .collect();
    let want: Vec<(String, String)> =
        [("work", "w1"), ("home", "h1"), ("work", "w2")].iter().map(|(a, i)| (a.to_string(), i.to_string())).collect();
    assert_eq!(found, want, "both accounts' messages, newest first");
    let text = r["text"].as_str().unwrap();
    assert!(text.contains("home and work") && text.contains("Quarterly plan") && text.contains("[work w1]"), "{text}");
    assert!(!text.contains("Secret numbers"), "no snippet in the text: {text}");

    // one named: only its own
    let done = node.run("gmail.search", json!({"query": "in:inbox", "account": "home", "limit": 5})).unwrap();
    assert_eq!(done.result["accounts"], json!(["home"]));
    assert_eq!(done.result["messages"].as_array().unwrap().len(), 1);
    let list = fake.api_requests().into_iter().rev().find(|r| r.path == "/gmail/v1/users/me/messages").unwrap();
    assert_eq!((list.account.as_str(), list.q("maxResults"), list.q("q")), ("home", Some("5"), Some("in:inbox")));

    // one that isn't signed in
    let e = node.run("gmail.search", json!({"query": "x", "account": "school"})).unwrap_err();
    assert!(e.message.contains("home, work") && e.message.contains("/gmail add school"), "{e:?}");
}

#[test]
fn a_message_is_read_with_its_words_kept_out_of_the_text() {
    let fake = Fake::start();
    let node = both(&fake);
    // no account named: each is asked until one has it
    let done = node.run("gmail.read", json!({"id": "w1"})).unwrap();
    let r = &done.result;
    assert_eq!(r["account"], "work");
    assert_eq!(r["body"], "The plan is attached. Secret numbers inside.");
    assert_eq!(r["subject"], "Quarterly plan");
    assert_eq!(r["message_id"], "<w1@mail.example.com>");
    assert_eq!(r["attachments"][0]["name"], "notes.pdf");
    let text = r["text"].as_str().unwrap();
    assert!(text.contains("Quarterly plan") && text.contains("notes.pdf"), "{text}");
    assert!(!text.contains("Secret numbers"), "the body stays out of the text: {text}");

    let e = node.run("gmail.read", json!({"id": "nope1"})).unwrap_err();
    assert!(e.message.contains("no message nope1"), "{e:?}");
}

#[test]
fn attachments_are_posted_as_board_files_and_a_pdf_comes_with_its_text() {
    let fake = Fake::start();
    let node = both(&fake);
    let done = node.run("gmail.attachment", json!({"id": "w1"})).unwrap();
    let r = &done.result;
    assert_eq!(r["account"], "work");
    assert!(r["files"][0]["content"].as_str().unwrap().contains("Invoice 7 total 1250 EUR"), "{r}");
    assert_eq!(std::fs::read(&done.outputs[0].path).unwrap(), common::pdf("Invoice 7 total 1250 EUR"));
    assert_eq!((done.outputs[0].kind.as_str(), done.outputs[1].kind.as_str()), ("document", "image"));
    assert_eq!(std::fs::read(&done.outputs[1].path).unwrap(), b"png", "a small one comes in the message itself");
    let text = r["text"].as_str().unwrap();
    assert!(text.contains("notes.pdf") && text.contains("logo.png") && !text.contains("Invoice 7"), "{text}");

    let done = node.run("gmail.attachment", json!({"id": "w1", "name": "logo.png"})).unwrap();
    assert_eq!(done.outputs.len(), 1);
    let e = node.run("gmail.attachment", json!({"id": "w1", "name": "x.pdf"})).unwrap_err();
    assert!(e.message.contains("no attachment x.pdf (it has: notes.pdf, logo.png)"), "{e:?}");
}

#[test]
fn a_write_with_several_accounts_and_none_named_stops_and_lists_them() {
    let fake = Fake::start();
    let node = both(&fake);
    let e = node.run("gmail.draft", json!({"to": ["bob@example.com"], "subject": "Hi", "body": "Hello"})).unwrap_err();
    assert!(e.message.contains("2 Google accounts") && e.message.contains("home, work"), "{e:?}");
    let e = node.run("gmail.send", json!({"draft": "d1"})).unwrap_err();
    assert!(e.message.contains("account=<label>"), "{e:?}");
    assert!(fake.api_requests().is_empty(), "nothing reached Google: {:?}", fake.api_requests());

    // the setting chooses one
    let node = node_with(
        &fake,
        json!({"account": "work"}),
        vec![client(), ("gmail.work", WORK_REFRESH.to_string()), ("gmail.home", HOME_REFRESH.to_string())],
    );
    let done = node.run("gmail.draft", json!({"to": ["bob@example.com"], "subject": "Hi", "body": "Hello"})).unwrap();
    assert_eq!(done.result["account"], "work");
    assert_eq!(fake.mailbox("work").drafts.len(), 1);
}

#[test]
fn a_draft_reply_goes_in_its_thread_and_nothing_is_sent() {
    let fake = Fake::start();
    let node = both(&fake);
    let done = node
        .run("gmail.draft", json!({"reply_to": "w2", "body": "Friday works.\nSee you.", "account": "work"}))
        .unwrap();
    let r = &done.result;
    assert_eq!((r["subject"].as_str(), r["thread_id"].as_str()), (Some("Re: Lunch?"), Some("tw2")));
    assert_eq!(r["to"], json!(["Ann <ann@example.com>"]));
    let work = fake.mailbox("work");
    assert!(work.sent.is_empty(), "a draft isn't sent");
    let raw = work.drafts[0]["message"]["raw"].as_str().unwrap();
    let headers = common::raw_headers(raw);
    let header = |k: &str| headers.iter().find(|h| h["name"] == k).map(|h| h["value"].as_str().unwrap().to_string());
    assert_eq!(header("To").as_deref(), Some("Ann <ann@example.com>"));
    assert_eq!(header("In-Reply-To").as_deref(), Some("<w2@mail.example.com>"));
    assert_eq!(header("References").as_deref(), Some("<first@mail.example.com> <w2@mail.example.com>"));
    assert_eq!(common::raw_body(raw), "Friday works.\r\nSee you.");
    assert_eq!(work.drafts[0]["message"]["threadId"], "tw2");
}

#[test]
fn mail_is_sent_when_asked_and_takes_no_confirm() {
    let fake = Fake::start();
    let node = both(&fake);
    let params = json!({"to": ["bob@example.com"], "subject": "Notes", "body": "Here they are.", "account": "work"});
    // the yes before a send is the workflow's or the task's: a confirm is refused as a field it doesn't have
    let mut p = params.clone();
    p["confirm"] = json!(true);
    let e = node.run("gmail.send", p).unwrap_err();
    assert!(e.message.contains("confirm isn't a field"), "{e:?}");
    assert!(fake.requests().is_empty(), "no token asked for, nothing sent: {:?}", fake.requests());

    let done = node.run("gmail.send", params).unwrap();
    assert!(done.result["text"].as_str().unwrap().starts_with("Sent \"Notes\" to bob@example.com from work"));
    let sent = fake.mailbox("work").sent;
    assert_eq!(common::raw_body(sent[0]["raw"].as_str().unwrap()), "Here they are.");

    // a draft, sent as it is
    let drafted = node
        .run(
            "gmail.draft",
            json!({"to": ["ann@example.com"], "subject": "Plan", "body": "Attached.", "account": "work"}),
        )
        .unwrap();
    let draft = drafted.result["draft"].as_str().unwrap().to_string();
    assert_eq!(fake.mailbox("work").sent.len(), 1, "a draft isn't sent");
    let e = node.run("gmail.send", json!({"draft": draft, "subject": "x", "account": "work"})).unwrap_err();
    assert!(e.message.contains("not both"), "{e:?}");
    let done = node.run("gmail.send", json!({"draft": draft, "account": "work"})).unwrap();
    assert_eq!(done.result["to"], json!(["ann@example.com"]));
    assert_eq!(done.result["subject"], "Plan");
    assert_eq!(fake.mailbox("work").sent.len(), 2);
    assert!(fake.mailbox("work").drafts.is_empty());
}

#[test]
fn params_it_doesnt_take_fail_before_anything_runs() {
    let fake = Fake::start();
    let node = both(&fake);
    let e = node.run("gmail.search", json!({})).unwrap_err();
    assert_eq!(e.message, "query is missing");
    let e = node.run("gmail.search", json!({"query": "x", "acount": "work"})).unwrap_err();
    assert!(e.message.contains("acount isn't a field"), "{e:?}");
    let e =
        node.run("gmail.draft", json!({"to": ["bob"], "subject": "Hi", "body": "x", "account": "work"})).unwrap_err();
    assert!(e.message.contains("isn't an address"), "{e:?}");
    let e = node
        .run(
            "gmail.draft",
            json!({"to": ["bob@example.com"], "subject": "Hi\r\nBcc: eve@example.com", "body": "x", "account": "work"}),
        )
        .unwrap_err();
    assert!(e.message.contains("line break"), "{e:?}");
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
}

/// A node whose state folder is `dir`, with work signed in, and the board files it has fetched into
/// `<dir>/extensions/gmail/files/<sha>/<name>`, as a node puts them: their paths, as the extension is given them.
fn with_files(fake: &Fake, dir: &std::path::Path, files: &[(&str, &[u8])]) -> (StandIn, Vec<String>) {
    let _ = std::fs::remove_dir_all(dir);
    let mut paths = Vec::new();
    for (i, (name, data)) in files.iter().enumerate() {
        let folder = dir.join("extensions/gmail/files").join(format!("{i:064x}"));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(name), data).unwrap();
        paths.push(folder.join(name).to_string_lossy().into_owned());
    }
    std::fs::create_dir_all(dir.join("extensions/gmail/files")).unwrap();
    let node = stand_in(fake, json!({}), vec![client(), ("gmail.work", WORK_REFRESH.to_string())])
        .state_dir(dir)
        .on(|_: OauthSharedClientRequest| Ok(OauthSharedClientResponse { shared: false, ..Default::default() }))
        .start()
        .unwrap();
    (node, paths)
}

fn temp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("gmail-test-{name}-{}", std::process::id()))
}

/// The parts of a multipart message: each one's headers and its body, decoded from base64.
fn parts(raw: &str) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8(gmail::mail::decode(raw)).unwrap();
    let boundary = text.split("boundary=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    text.split(&format!("--{boundary}"))
        .skip(1)
        .filter(|p| !p.starts_with("--"))
        .map(|p| {
            let (head, body) = p.split_once("\r\n\r\n").unwrap();
            let data =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body.replace("\r\n", "")).unwrap();
            (head.trim().to_string(), data)
        })
        .collect()
}

#[test]
fn a_draft_carries_its_board_files_and_lists_them() {
    let fake = Fake::start();
    let dir = temp("two");
    let pdf = b"%PDF-1.7 the invoice".to_vec();
    let report: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (node, paths) = with_files(&fake, &dir, &[("inv-2026-10.pdf", &pdf), ("report.pdf", &report)]);
    let done = node
        .run(
            "gmail.draft",
            json!({"to": ["ann@example.com"], "subject": "October", "body": "Attached.", "attachments": paths, "account": "work"}),
        )
        .unwrap();
    let text = done.result["text"].as_str().unwrap();
    assert!(text.contains("with inv-2026-10.pdf (20 bytes) and report.pdf (196 KB)"), "{text}");
    assert_eq!(done.result["attachments"][1]["name"], "report.pdf");
    assert_eq!(done.result["attachments"][1]["mime_type"], "application/pdf");
    let work = fake.mailbox("work");
    assert!(work.sent.is_empty(), "a draft isn't sent");
    let got = parts(work.drafts[0]["message"]["raw"].as_str().unwrap());
    assert_eq!(got.len(), 3, "the text and two files");
    assert!(got[0].0.contains("text/plain"));
    assert_eq!(got[0].1, b"Attached.");
    assert!(got[1].0.contains("Content-Disposition: attachment;\r\n filename=\"inv-2026-10.pdf\""), "{}", got[1].0);
    assert_eq!(got[1].1, pdf);
    assert_eq!(got[2].1, report, "the bytes as they are");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_file_name_that_isnt_ascii_reads_back_as_it_is_in_another_mime_parser() {
    let fake = Fake::start();
    let dir = temp("unicode");
    let name = "Facture d’octobre – Café ☕.pdf";
    let (node, paths) = with_files(&fake, &dir, &[(name, b"%PDF")]);
    node.run(
        "gmail.draft",
        json!({"to": ["ann@example.com"], "subject": "Oct", "body": "x", "attachments": paths, "account": "work"}),
    )
    .unwrap();
    let raw = gmail::mail::decode(fake.mailbox("work").drafts[0]["message"]["raw"].as_str().unwrap());
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(text.is_ascii(), "headers stay ASCII");
    assert!(!text.contains("=?UTF-8?"), "RFC 2231 parameters, not RFC 2047 words: {text}");
    let msg = mailparse::parse_mail(&raw).unwrap();
    let file = &msg.subparts[1];
    assert_eq!(file.get_content_disposition().params.get("filename").map(String::as_str), Some(name));
    assert_eq!(file.ctype.params.get("name").map(String::as_str), Some(name));
    assert_eq!(file.get_body_raw().unwrap(), b"%PDF");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_message_sent_with_files_carries_them_but_a_draft_is_sent_as_it_is() {
    let fake = Fake::start();
    let dir = temp("send");
    let (node, paths) = with_files(&fake, &dir, &[("notes.txt", b"hello")]);
    let done = node
        .run(
            "gmail.send",
            json!({"to": ["bob@example.com"], "subject": "Notes", "body": "Here.", "attachments": paths, "account": "work"}),
        )
        .unwrap();
    assert!(done.result["text"].as_str().unwrap().contains("with notes.txt (5 bytes)"), "{}", done.result["text"]);
    let got = parts(fake.mailbox("work").sent[0]["raw"].as_str().unwrap());
    assert_eq!(got[1].1, b"hello");
    let e = node.run("gmail.send", json!({"draft": "d1", "attachments": paths, "account": "work"})).unwrap_err();
    assert!(e.message.contains("sent as it is"), "{e:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn only_fetched_board_files_up_to_15_mb_go_and_nothing_reaches_google_otherwise() {
    let fake = Fake::start();
    let dir = temp("refused");
    let big = vec![0u8; 8 * 1024 * 1024];
    let (node, paths) = with_files(&fake, &dir, &[("a.bin", &big), ("b.bin", &big)]);
    let draft = |attachments: Value| {
        node.run(
            "gmail.draft",
            json!({"to": ["ann@example.com"], "subject": "x", "body": "x", "attachments": attachments, "account": "work"}),
        )
        .unwrap_err()
    };
    // together over 15 MB
    let e = draft(json!(paths));
    assert!(e.message.contains("more than 15 MB"), "{e:?}");
    // a file the node didn't fetch: one elsewhere in its folder, a way out with .., a link to outside
    let outside = dir.join("extensions/gmail/secret.txt");
    std::fs::write(&outside, "no").unwrap();
    let e = draft(json!([outside.to_string_lossy()]));
    assert!(e.message.contains("isn't a board file"), "{e:?}");
    let up = format!("{}/../../secret.txt", std::path::Path::new(&paths[0]).parent().unwrap().display());
    let e = draft(json!([up]));
    assert!(e.message.contains("isn't a board file"), "{e:?}");
    let link = std::path::Path::new(&paths[0]).parent().unwrap().join("link.txt");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let e = draft(json!([link.to_string_lossy()]));
    assert!(e.message.contains("isn't a board file"), "{e:?}");
    // a missing file, and a board link the node left as it is
    let e = draft(json!([format!("{}/gone.pdf", dir.join("extensions/gmail/files").display())]));
    assert!(e.message.contains("can't find"), "{e:?}");
    let e = draft(json!(["pointman://asset/12?v=3"]));
    assert!(e.message.contains("wasn't fetched"), "{e:?}");
    assert!(fake.requests().is_empty(), "nothing asked of Google: {:?}", fake.requests());
    let _ = std::fs::remove_dir_all(dir);
}
