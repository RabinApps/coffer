# frozen_string_literal: true

# Installs the prebuilt release archives. To bump: set `version` and replace
# each `sha256` with the value in that release's coffer-vX-<target>.tar.gz.sha256.
class Coffer < Formula
  desc "Credential broker and encrypted memory store for AI agents"
  homepage "https://github.com/RabinApps/coffer"
  version "0.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "c1ce500f982a9ddf5b92cf9652aa3d1496886242be2103af00e827093d107de0"
    end
    on_intel do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "2816a300808d7330e4c1165cfe51454b8de69f852d93c3ab000c1ecf413025e9"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/RabinApps/coffer/releases/download/v#{version}/coffer-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0f5283f01a348cd27aa2c7d83a232f7ebdec926e5aa3a372c80adeec9953e3f4"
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
