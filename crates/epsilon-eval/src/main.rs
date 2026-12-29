use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    epsilon_eval::run_eval_cli().await
}
