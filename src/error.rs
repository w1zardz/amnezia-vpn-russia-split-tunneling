use thiserror::Error;

pub type Result<T> = std::result::Result<T, AppError>;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Catalog(String),

    #[error("{0}")]
    Build(String),

    #[error("{0}")]
    Refresh(String),

    #[error("{0}")]
    Resolve(String),

    #[error("{0}")]
    Import(String),

    #[error("{0}")]
    Privacy(String),

    #[error("{0}")]
    LogAnalyze(String),

    #[error("{0}")]
    Update(String),

    #[error("{0}")]
    UpdateDeferred(String),

    #[error("{0}")]
    SessionChanged(String),

    #[error("{0}")]
    Guard(String),

    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),

    #[error("ошибка JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl AppError {
    pub fn is_deferred(&self) -> bool {
        matches!(self, Self::UpdateDeferred(_))
    }
}
