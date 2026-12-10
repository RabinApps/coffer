# frozen_string_literal: true

# Installs the prebuilt release archives. To bump: set `version` and replace
# each `sha256` with the value in that release's coffer-vX-<target>.tar.gz.sha256.
class Coffer < Formula
  desc "Credential broker and encrypted memory store for AI agents"
  homepage "https://github.com/RabinApps/coffer"
  version "0.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "c57944f3374c15c015fb3b84b509c6dcf1db70041d7765f1943febdbb2950396"
    end
    on_intel do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "08df08df7edf02628fa7c436de1112749dde3242b9ec552dcdb00fffd49eac3b"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "9036772fbe4d4250c1902991d61bc55a6985d5dd37b7420fcb25744872e3e77e"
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
