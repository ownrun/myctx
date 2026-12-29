pub(crate) mod upload;

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use myctx_console_api::endpoint::EmptyJson;
use myctx_console_api::endpoints;
use myctx_console_api::transfers::{
    ContentFileTextResponse, FileDownloadQuery, MultipartInitRequest, MultipartInitResponse,
    MultipartPartResponse, MultipartStatusResponse, UploadFileQuery, UploadedFileView,
};
use myctx_types::{RecordUuid, UploadFilename, UploadUuid};
use web_sys::{AbortSignal, Blob};

use self::upload::UploadTarget;
use super::error::ApiClientError;
use super::request::{ApiRequest, RequestBody, RouteGroup};
use super::{ApiCall, ConsoleApi};

/// Owned fluent builder for a file upload in one request.
#[must_use = "upload calls do nothing unless awaited"]
pub struct UploadCall {
    client: ConsoleApi,
    target: UploadTarget,
    file: web_sys::File,
    description: Option<String>,
    signal: Option<AbortSignal>,
}

impl UploadCall {
    pub fn description(mut self, description: Option<&str>) -> Self {
        self.description = description
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    pub fn signal(mut self, signal: &AbortSignal) -> Self {
        self.signal = Some(signal.clone());
        self
    }

    pub fn into_call(self) -> ApiCall<UploadedFileView> {
        let form = RequestBody::multipart_file(
            &self.file,
            self.target.filename().map(UploadFilename::as_str),
            self.description.as_deref(),
            self.target.details().filter(|details| !details.is_empty()),
        );
        let req = ApiRequest::send_bytes(
            endpoints::UPLOAD_FILE,
            (),
            &upload_query(&self.target),
            form,
        )
        .expect_uploaded_file(&[201], self.target.attach_to());
        ApiCall {
            client: self.client,
            request: req,
            signal: self.signal,
        }
    }
}

impl IntoFuture for UploadCall {
    type Output = Result<UploadedFileView, ApiClientError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output>>>;

    fn into_future(self) -> Self::IntoFuture {
        self.into_call().into_future()
    }
}

impl ConsoleApi {
    pub fn file_text_preview(
        &self,
        file_id: RecordUuid,
        version: Option<i32>,
    ) -> ApiCall<ContentFileTextResponse> {
        let query = FileDownloadQuery {
            version,
            inline: None,
        };
        self.call(
            ApiRequest::get(endpoints::GET_FILE_TEXT, file_id.into(), &query)
                .route_group(RouteGroup::File),
        )
    }

    pub fn upload_file(&self, target: UploadTarget, file: &web_sys::File) -> UploadCall {
        UploadCall {
            client: self.clone(),
            target,
            file: file.clone(),
            description: None,
            signal: None,
        }
    }

    pub fn multipart_init(&self, req: &MultipartInitRequest) -> ApiCall<MultipartInitResponse> {
        self.call(ApiRequest::send(endpoints::START_UPLOAD, (), req).route_group(RouteGroup::File))
    }

    pub fn multipart_status(&self, upload_id: UploadUuid) -> ApiCall<MultipartStatusResponse> {
        self.call(
            ApiRequest::get(endpoints::GET_UPLOAD, upload_id, &()).route_group(RouteGroup::File),
        )
    }

    pub fn multipart_part(
        &self,
        upload_id: UploadUuid,
        part_number: u32,
        chunk: &Blob,
    ) -> ApiCall<MultipartPartResponse> {
        self.call(ApiRequest::send_bytes(
            endpoints::UPLOAD_PART,
            (upload_id, part_number),
            &(),
            RequestBody::Blob(chunk.clone()),
        ))
    }

    pub fn multipart_complete(
        &self,
        upload_id: UploadUuid,
        attach_to: Option<RecordUuid>,
    ) -> ApiCall<UploadedFileView> {
        self.call(
            ApiRequest::send(endpoints::COMPLETE_UPLOAD, upload_id, &EmptyJson {})
                .route_group(RouteGroup::File)
                .expect_uploaded_file(&[200, 201], attach_to),
        )
    }

    pub fn multipart_abort(&self, upload_id: UploadUuid) -> ApiCall<()> {
        self.call(
            ApiRequest::send_nothing(endpoints::ABORT_UPLOAD, upload_id)
                .route_group(RouteGroup::File),
        )
    }
}

/// `version` names an earlier one. Without it, the current contents.
pub fn build_file_download_url(file_id: RecordUuid, inline: bool, version: Option<i32>) -> String {
    let query = FileDownloadQuery {
        version,
        inline: inline.then_some(true),
    };
    endpoints::DOWNLOAD_FILE.url(&file_id.into(), &query)
}

pub(super) fn upload_query(target: &UploadTarget) -> UploadFileQuery {
    match target {
        UploadTarget::New {
            space,
            prefix,
            attach_to,
            sensitive,
            ..
        } => UploadFileQuery {
            space: Some(space.clone()),
            prefix: Some(prefix.clone()),
            attach_to: *attach_to,
            sensitive: *sensitive,
            ..UploadFileQuery::default()
        },
        UploadTarget::Replace { file_id, revision } => UploadFileQuery {
            replace_file_id: Some(*file_id),
            expected_revision: Some(*revision),
            ..UploadFileQuery::default()
        },
    }
}
