class Akv < Formula
  desc "Local-first secret scanner, OS keyring manager, and in-memory env runner"
  homepage "https://github.com/Authkestra/vault"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Authkestra/vault/releases/download/v0.2.0/akv-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "1d31a145c5402095439a3754ee3df490704bb93523c75d87b41fab0118ac7adf"
    else
      url "https://github.com/Authkestra/vault/releases/download/v0.2.0/akv-v0.2.0-x86_64-apple-darwin.tar.gz"
      sha256 "c80fc9aa3e19da7b04e2d7d40d04c1a215824d18ecf08bda02c3cbdd0a96d27c"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/Authkestra/vault/releases/download/v0.2.0/akv-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "6dc84e21e6631c9a01a5dbcf6702a2377bf5efa1a78ded7e5119e65f1004cb65"
    end
  end

  def install
    bin.install "akv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/akv --version")
  end
end
