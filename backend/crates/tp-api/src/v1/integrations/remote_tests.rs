use super::*;
use crate::v1::integrations::{Connection, group_for, visible};
use wiremock::matchers::{body_json, body_string, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(server: &MockServer) -> ViceVox {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    ViceVox {
        http: Client::builder().no_proxy().build().unwrap(),
        origin: server.uri(),
    }
}

fn connection() -> Connection {
    Connection {
        id: Uuid::now_v7(),
        token: Credential::Key("example".into()),
        remote_workspace: Some(Uuid::now_v7()),
        account_ids: vec![Uuid::now_v7(), Uuid::now_v7()],
    }
}

fn request(link: &Connection) -> PostRequest {
    PostRequest {
        connection_id: link.id,
        account_ids: link.account_ids.clone(),
        media: Vec::new(),
        text: "A short post".into(),
        title: None,
        destination: None,
        run_at: None,
    }
}

fn action(link: &Connection, id: Uuid, status: &str) -> serde_json::Value {
    json!({
        "id": id, "account_id": link.account_ids[0], "workspace_id": link.remote_workspace,
        "status": status, "type": "post", "params": {"text":"A short post"},
        "created_at": Utc::now(), "requested_by": {"name": "private"}
    })
}

#[test]
fn schedule_bounds_and_account_selection_fail_closed() {
    let link = connection();
    let mut post = request(&link);
    let now = Utc::now();
    assert!(post.validate(&link, now).is_ok());
    for delay in [chrono::Duration::seconds(59), chrono::Duration::days(31)] {
        post.run_at = Some(now + delay);
        assert!(post.validate(&link, now).is_err());
    }
    post.run_at = Some(now + chrono::Duration::days(1));
    assert!(post.validate(&link, now).is_ok());
    post.account_ids.push(link.account_ids[0]);
    assert!(post.validate(&link, now).is_err());
    post.account_ids = vec![Uuid::now_v7()];
    assert!(post.validate(&link, now).is_err());
    post.account_ids = link.account_ids.clone();
    post.connection_id = Uuid::now_v7();
    assert!(post.validate(&link, now).is_err());
}

#[test]
fn only_posts_from_approved_accounts_are_visible() {
    let link = connection();
    let mut item: SocialPost =
        serde_json::from_value(action(&link, Uuid::now_v7(), "queued")).unwrap();
    assert!(visible(&link, &item));
    assert!(
        serde_json::to_value(&item)
            .unwrap()
            .get("requested_by")
            .is_none()
    );
    item.kind = "reply".into();
    assert!(!visible(&link, &item));
    item.kind = "post".into();
    item.account_id = Uuid::now_v7();
    assert!(!visible(&link, &item));
    item.account_id = link.account_ids[0];
    item.workspace_id = Uuid::now_v7();
    assert!(!visible(&link, &item));
}

#[tokio::test]
async fn oauth_uses_pkce_and_rotates_only_expiring_tokens() {
    let server = MockServer::start().await;
    let api = client(&server);
    let redirect = "http://localhost:4300/app/social";
    Mock::given(method("POST"))
        .and(path("/oauth/register"))
        .and(body_json(json!({
            "client_name": "Outhey",
            "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"client_id":"client"})))
        .expect(1)
        .mount(&server)
        .await;
    let pending = Pending {
        client_id: api.register(redirect).await.unwrap(),
        redirect: redirect.into(),
        verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into(),
    };
    let url = ViceVox::authorize(&pending, Uuid::new_v4()).unwrap();
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("scope=content_read+content_publish"));
    assert!(url.contains("code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    assert!(!url.contains(&pending.verifier));
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token":"new", "refresh_token":"another", "expires_in":3600
        })))
        .expect(2)
        .mount(&server)
        .await;
    let now = Utc::now();
    let token = api.exchange(&pending, "code", now).await.unwrap();
    assert!(api.renew(&token, now).await.unwrap().is_none());
    assert!(
        api.renew(&token, now + chrono::Duration::hours(1))
            .await
            .unwrap()
            .is_some()
    );
    Mock::given(method("POST"))
        .and(path("/oauth/revoke"))
        .and(body_string("client_id=client&token=another"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    api.revoke(&token).await.unwrap();
    api.revoke(&Credential::Key("example".into()))
        .await
        .unwrap();
    server.verify().await;
}

#[tokio::test]
async fn media_is_limited_to_ready_assets_and_excludes_download_links() {
    let link = connection();
    let server = MockServer::start().await;
    let api = client(&server);
    let workspace = link.selected().unwrap();
    let cursor = Uuid::now_v7();
    let id = Uuid::now_v7();
    Mock::given(method("GET"))
        .and(path(format!("/v1/workspaces/{workspace}/media")))
        .and(query_param("before", cursor.to_string()))
        .and(query_param("status", "ready"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items":[{"id":id, "display_name":"Image", "media_type":"image", "url":"private"}],
            "next_cursor":id
        })))
        .expect(1)
        .mount(&server)
        .await;
    let page = api
        .media(&link.token, workspace, Some(cursor))
        .await
        .unwrap();
    assert_eq!(page.next_cursor, Some(id));
    assert_eq!(page.items[0].id, id);
    assert!(!serde_json::to_string(&page).unwrap().contains("private"));
}

#[tokio::test]
async fn account_pages_respect_grants_and_platform_capabilities() {
    let link = connection();
    let server = MockServer::start().await;
    let api = client(&server);
    let workspace = link.selected().unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .and(header("authorization", "Bearer example"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"workspace_grants":[
                {"workspace_id": workspace,"permissions":["content_read","content_publish"]},
                {"workspace_id": Uuid::now_v7(),"permissions":["content_read"]}
            ]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let account = json!({"id": link.account_ids[0], "workspace_id":workspace,
        "platform":"linkedin","status":"active","actions":["post"]});
    let other = json!({"id": link.account_ids[1], "workspace_id":workspace,
        "platform":"slack","status":"active","actions":["reply"]});
    Mock::given(method("GET"))
        .and(path(format!("/v1/workspaces/{workspace}/accounts")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accounts":[account,other]})))
        .expect(1)
        .mount(&server)
        .await;
    let mut accounts = api.accounts(&link.token, None).await.unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        group_for(&[link.account_ids[0]], &accounts).unwrap(),
        Some(workspace)
    );
    assert!(group_for(&link.account_ids, &accounts).is_err());
    accounts.push(
        serde_json::from_value(
            json!({"id":link.account_ids[1], "workspace_id":Uuid::now_v7(),
        "platform":"x","status":"active","actions":["post"]}),
        )
        .unwrap(),
    );
    assert!(group_for(&link.account_ids, &accounts).is_err());
}

#[tokio::test]
async fn actions_use_one_bulk_request_with_a_stable_key_and_support_cancellation() {
    let link = connection();
    let server = MockServer::start().await;
    let api = client(&server);
    let workspace = link.selected().unwrap();
    let id = Uuid::now_v7();
    let route = format!("/v1/workspaces/{workspace}/actions");
    let mut post = request(&link);
    assert!(post.payload().get("run_at").is_none());
    post.run_at = Some(Utc::now() + chrono::Duration::hours(2));
    let scheduled = action(&link, id, "scheduled");
    Mock::given(method("POST"))
        .and(path(&route))
        .and(header("Idempotency-Key", "stable-key"))
        .and(body_json(
            json!({"type":"post","account_ids":link.account_ids, "text":post.text,
            "media":[],"run_at":post.run_at}),
        ))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({"actions":[scheduled]})))
        .expect(1)
        .mount(&server)
        .await;
    let result = api
        .publish(&link.token, workspace, &post, "stable-key")
        .await
        .unwrap();
    assert_eq!(result.actions[0].id, id);
    Mock::given(method("GET"))
        .and(path(&route))
        .and(query_param("type", "post"))
        .and(query_param("status", "scheduled"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"actions":[scheduled]})))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        api.history(&link.token, workspace, None, true)
            .await
            .unwrap()
            .actions[0]
            .status,
        "scheduled"
    );
    Mock::given(method("POST"))
        .and(path(format!("/v1/actions/{id}/cancel")))
        .respond_with(ResponseTemplate::new(200).set_body_json(action(&link, id, "canceled")))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        api.cancel(&link.token, id).await.unwrap().status,
        "canceled"
    );
}
