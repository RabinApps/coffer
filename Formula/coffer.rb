# frozen_string_literal: true

# Installs the prebuilt release archives. To bump: set `version` and replace
# each `sha256` with the value in that release's coffer-vX-<target>.tar.gz.sha256.
class Coffer < Formula
  desc "Credential broker and encrypted memory store for AI agents"
  homepage "https://github.com/RabinApps/coffer"
  version "0.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "015f68fcf81d711d30c97ff08f7473ede54d6973644ba3be5245d5f2b8a91ea0"
    end
    on_intel do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "67ee1364b0242655158453b0c73b0e33594c6dcca4e6127031e712cb5ea4ab44"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "d075e3735f65d7646490f6fc197d2f72539bc3453c60970c2eaa4b854ec9e53b"
    end
  end

  def install
    bin.install "coffer", "coffer-memory"
    pkgshare.install "config.example.json", "config.memory.example.json"
    doc.install "README.md", "SECURITY.md", "LICENSE"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/coffer --version")
    assert_match version.to_s, shell_output("#{bin}/coffer-memory --version")
  end
end
