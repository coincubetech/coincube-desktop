#!/usr/bin/env ruby
# Structural regression checks use Ruby's standard-library YAML and XML parsers.
require 'yaml'
require 'rexml/document'

root = File.expand_path('../../..', __dir__)
checks = 0
check = lambda do |condition, message|
  abort message unless condition
  checks += 1
end

PINNED = /@[a-f0-9]{40}$/
SIGNING_JOBS = %w[windows_sign_executables windows_sign_msi].freeze
WINDOWS_JOBS = %w[windows_build windows_sign_executables windows_package windows_sign_msi windows_verify].freeze
EXECUTABLES = %w[coincube.exe coincube-spark-bridge.exe coincube-mcp.exe].freeze
SIGNER_USES = %w[actions/checkout@ actions/download-artifact@ azure/login@ azure/artifact-signing-action@ actions/upload-artifact@].freeze
LOGOUT = "az logout\naz account clear\nexit 0\n"

%w[releases nightly].each do |workflow|
  data = YAML.load_file(File.join(root, '.github/workflows', "#{workflow}.yml"))
  jobs = data.fetch('jobs')
  prefix = "#{workflow}: "
  step = ->(job, name) { jobs.fetch(job).fetch('steps').find { |s| s['name'] == name } or abort(prefix + "#{job} lacks #{name}") }
  order = lambda do |job, wanted, message|
    names = jobs.fetch(job).fetch('steps').map { |s| s['name'] }
    positions = wanted.map { |name| names.index(name) }
    check.call(positions.none?(&:nil?) && positions == positions.sort, prefix + message)
  end

  check.call(data.fetch('permissions').fetch('id-token', 'none') == 'none', prefix + 'global OIDC permission')
  check.call(!jobs.key?('windows'), prefix + 'combined build-and-sign job returned')
  WINDOWS_JOBS.each { |name| check.call(jobs.key?(name), prefix + "missing #{name}") }

  environment = workflow == 'releases' ? 'windows-release-signing' : 'windows-nightly-signing'
  jobs.each do |name, job|
    if SIGNING_JOBS.include?(name)
      check.call(job.fetch('permissions') == { 'contents' => 'read', 'id-token' => 'write' }, prefix + "#{name} permissions")
      check.call(job['environment'] == environment, prefix + "#{name} signing environment")
    else
      check.call(job.fetch('permissions', {}).fetch('id-token', 'none') != 'write', prefix + "OIDC leaked to #{name}")
      check.call(!job.key?('environment') || !job['environment'].to_s.include?('signing'), prefix + "signing environment leaked to #{name}")
    end
    if WINDOWS_JOBS.include?(name) && !SIGNING_JOBS.include?(name)
      check.call(job.fetch('permissions') == { 'contents' => 'read' }, prefix + "#{name} must be read-only")
    end
    check.call(!job['continue-on-error'] && job.fetch('steps', []).none? { |s| s['continue-on-error'] }, prefix + "failure bypass in #{name}")
    platforms = job.fetch('strategy', {}).fetch('matrix', {}).fetch('include', [])
    check.call(platforms.none? { |leg| leg['platform'] == 'windows' }, prefix + 'unsigned Windows matrix leg')
  end

  # Every job guard must name the same repository: a guard left on a former
  # repository name skips its job silently instead of failing.
  guards = File.read(File.join(root, '.github/workflows', "#{workflow}.yml")).scan(/github\.repository == '([^']*)'/).flatten
  check.call(!guards.empty? && guards.uniq == ['coincubetech/coincube-desktop'], prefix + "repository guards #{guards.uniq.inspect}")

  expected_guard = if workflow == 'releases'
    "github.repository == 'coincubetech/coincube-desktop' && startsWith(github.ref, 'refs/tags/v') && github.event_name == 'push'"
  else
    "github.repository == 'coincubetech/coincube-desktop' && github.ref == 'refs/heads/master' && needs.check.outputs.should_run == 'true' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"
  end
  check.call(jobs.fetch('windows_build').fetch('if') == expected_guard, prefix + 'trusted source/event guard')
  # Later jobs inherit the guard by depending on the build; their own `if` could override it.
  WINDOWS_JOBS.drop(1).each { |name| check.call(!jobs.fetch(name).key?('if'), prefix + "#{name} overrides the build guard") }
  {
    'windows_sign_executables' => 'windows_build',
    'windows_package' => %w[windows_build windows_sign_executables],
    'windows_sign_msi' => %w[windows_build windows_package],
    'windows_verify' => %w[windows_build windows_sign_msi]
  }.each { |name, needs| check.call(jobs.fetch(name).fetch('needs') == needs, prefix + "#{name} dependency chain") }

  # Credentialed jobs: pinned actions plus this repository's verifier only.
  SIGNING_JOBS.each do |name|
    steps = jobs.fetch(name).fetch('steps')
    steps.each do |s|
      if s['uses']
        check.call(SIGNER_USES.any? { |allowed| s['uses'].start_with?(allowed) } && s['uses'].match?(PINNED),
          prefix + "#{name} runs unapproved action #{s['uses']}")
      else
        script = s.fetch('run')
        check.call(script.start_with?(". ./contrib/release/windows/signing.ps1\n") || script == LOGOUT,
          prefix + "#{name} runs unapproved command in #{s['name']}")
        check.call(s['shell'] == 'pwsh', prefix + "#{name} #{s['name']} shell")
      end
    end
    order.call(name, ['Require Windows signing configuration', steps[2]['name'], steps[3]['name'], 'Azure login (OIDC)',
      steps.find { |s| s.fetch('uses', '').start_with?('azure/artifact-signing-action@') }['name'], 'Azure logout',
      steps[-2]['name'], steps[-1]['name']], "#{name} configure/download/check/login/sign/logout/verify/upload order")
    check.call(steps[0].fetch('uses', '').start_with?('actions/checkout@') && steps[1]['name'] == 'Require Windows signing configuration' &&
      steps[2].fetch('uses', '').start_with?('actions/download-artifact@') && steps[-1].fetch('uses', '').start_with?('actions/upload-artifact@'),
      prefix + "#{name} must only sign downloaded files and upload them last")
    check.call(steps.count { |s| s.fetch('uses', '').start_with?('azure/artifact-signing-action@') } == 1, prefix + "#{name} signer count")
    check.call(step.call(name, 'Azure logout')['if'] == 'always()', prefix + "#{name} logout must always run")
    required = step.call(name, 'Require Windows signing configuration').fetch('env')
    %w[AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_SUBSCRIPTION_ID AZURE_ENDPOINT AZURE_CODE_SIGNING_NAME AZURE_CERT_PROFILE_NAME].each do |var|
      check.call(required[var] == "${{ vars.#{var} }}", prefix + "#{name} missing configuration #{var}")
    end
    login = step.call(name, 'Azure login (OIDC)')
    check.call(!login.fetch('with').key?('creds'), prefix + "#{name} OIDC login credentials")
    inputs = steps.find { |s| s.fetch('uses', '').start_with?('azure/artifact-signing-action@') }.fetch('with')
    check.call(inputs['file-digest'] == 'SHA256' && inputs['timestamp-digest'] == 'SHA256' &&
      inputs['timestamp-rfc3161'] == 'http://timestamp.acs.microsoft.com', prefix + "#{name} digest/timestamp configuration")
    check.call(inputs['cache-dependencies'] == false && inputs['exclude-environment-credential'] == true,
      prefix + "#{name} cached signer or standing credential fallback")
    check.call(inputs.keys.none? { |key| key.start_with?('azure-') }, prefix + "#{name} standing Azure credentials")
  end

  exe_signer = jobs.fetch('windows_sign_executables').fetch('steps').find { |s| s.fetch('uses', '').start_with?('azure/artifact-signing-action@') }
  expected_paths = EXECUTABLES.map { |exe| "${{ github.workspace }}\\windows-signing\\#{exe}" }
  check.call(exe_signer.fetch('with').fetch('files').lines.map(&:strip) == expected_paths, prefix + 'all three exact payload paths')
  check.call(step.call('windows_sign_executables', 'Require exact unsigned payload')['run'].include?(
    "Assert-WindowsStagedFiles -Root windows-signing -Names @('coincube.exe', 'coincube-spark-bridge.exe', 'coincube-mcp.exe')"),
    prefix + 'exact unsigned payload before login')
  verify = step.call('windows_sign_executables', 'Verify executable signatures')['run']
  EXECUTABLES.each { |exe| check.call(verify.include?("windows-signing/#{exe}"), prefix + "unverified signed #{exe}") }
  msi_name = 'coincube-desktop-$env:COINCUBE_VERSION-$env:WINDOWS_TARGET.msi'
  check.call(step.call('windows_sign_msi', 'Require exact unsigned installer')['run'].include?(%(-Root windows-signing -Names @("#{msi_name}"))),
    prefix + 'exact unsigned installer before login')
  check.call(step.call('windows_sign_msi', 'Verify MSI signature')['run'].include?("windows-signing/#{msi_name}"), prefix + 'unverified MSI')

  # Artifact handoffs: each job consumes what the previous one produced.
  uploads = ->(job) { jobs.fetch(job).fetch('steps').select { |s| s.fetch('uses', '').start_with?('actions/upload-artifact@') } }
  downloads = ->(job) { jobs.fetch(job).fetch('steps').select { |s| s.fetch('uses', '').start_with?('actions/download-artifact@') } }
  WINDOWS_JOBS.each do |name|
    (uploads.call(name) + downloads.call(name)).each { |s| check.call(s['uses'].match?(PINNED), prefix + "#{name} unpinned artifact action") }
  end
  handoffs = {
    'windows_sign_executables' => [%w[windows-unsigned-executables windows-signing]],
    'windows_package' => [%w[windows-signed-executables target/minimal], %w[windows-installer-icon windows-icon]],
    'windows_sign_msi' => [%w[windows-unsigned-msi windows-signing]],
    'windows_verify' => [%w[windows-signed-msi windows-verify]]
  }
  handoffs.each do |name, wanted|
    got = downloads.call(name).map { |s| [s.fetch('with')['name'], s.fetch('with')['path']] }
    check.call(got == wanted, prefix + "#{name} downloads")
  end
  intermediates = WINDOWS_JOBS[0..3].flat_map { |name| uploads.call(name) }
  check.call(intermediates.map { |s| s.fetch('with')['name'] }.sort ==
    %w[windows-installer-icon windows-signed-executables windows-signed-msi windows-unsigned-executables windows-unsigned-msi],
    prefix + 'intermediate artifact names')
  intermediates.each do |s|
    # Long enough to survive two release approvals, short enough to stay a byproduct.
    check.call(s.fetch('with')['retention-days'] == 7, prefix + "#{s['name']} retention")
    check.call(!s.fetch('with')['name'].start_with?('release-', 'coincube-desktop-'), prefix + "#{s['name']} could be published")
  end
  check.call(uploads.call('windows_verify').length == 1, prefix + 'verification stages exactly one artifact')

  # A restored cache could overwrite downloaded files, so only the build may use one.
  WINDOWS_JOBS.drop(1).each do |name|
    check.call(jobs.fetch(name).fetch('steps').none? { |s| s.fetch('uses', '').start_with?('actions/cache') },
      prefix + "#{name} restores a build cache")
  end

  # Every handoff is bound to digests in the producing job's outputs.
  digest_outputs = {
    'windows_build' => { 'unsigned_executables' => '${{ steps.digest.outputs.executables }}', 'icon' => '${{ steps.digest.outputs.icon }}' },
    'windows_sign_executables' => { 'signed_executables' => '${{ steps.verify.outputs.digest }}' },
    'windows_package' => { 'unsigned_msi' => '${{ steps.package.outputs.digest }}' },
    'windows_sign_msi' => { 'signed_msi' => '${{ steps.verify.outputs.digest }}' }
  }
  digest_outputs.each do |name, outputs|
    outputs.each { |key, value| check.call(jobs.fetch(name).fetch('outputs')[key] == value, prefix + "#{name} #{key} digest output") }
  end
  {
    ['windows_sign_executables', 'Require exact unsigned payload'] => ['${{ needs.windows_build.outputs.unsigned_executables }}', 'windows-signing'],
    ['windows_package', 'Verify executable signatures before packaging'] => ['${{ needs.windows_sign_executables.outputs.signed_executables }}', 'target/minimal'],
    ['windows_sign_msi', 'Require exact unsigned installer'] => ['${{ needs.windows_package.outputs.unsigned_msi }}', 'windows-signing']
  }.each do |(name, step_name), (expected, root)|
    s = step.call(name, step_name)
    check.call(s.fetch('env', {})['EXPECTED_DIGEST'] == expected &&
      s['run'].include?("Assert-WindowsStagedDigest -Root #{root} -Expected $env:EXPECTED_DIGEST"), prefix + "#{name} digest check")
  end
  package_check = step.call('windows_package', 'Verify executable signatures before packaging')
  check.call(package_check['env']['EXPECTED_ICON'] == '${{ needs.windows_build.outputs.icon }}' &&
    package_check['run'].include?('Assert-WindowsStagedDigest -Root windows-icon -Expected $env:EXPECTED_ICON'), prefix + 'icon digest check')
  check.call(jobs.fetch('windows_verify').fetch('env')['EXPECTED_DIGEST'] == '${{ needs.windows_sign_msi.outputs.signed_msi }}',
    prefix + 'verify signed MSI digest source')
  ['Verify MSI signature before extraction', 'Re-verify MSI before staging'].each do |name|
    check.call(step.call('windows_verify', name)['run'].include?('Assert-WindowsStagedDigest -Root windows-verify -Expected $env:EXPECTED_DIGEST'),
      prefix + "#{name} digest")
  end
  %w[windows_sign_executables windows_sign_msi].each do |name|
    login = jobs.fetch(name).fetch('steps').index { |s| s['name'] == 'Azure login (OIDC)' }
    checked = jobs.fetch(name).fetch('steps').index { |s| s.fetch('run', '').include?('Assert-WindowsStagedDigest') }
    check.call(checked && checked < login, prefix + "#{name} digest checked before login")
  end

  package = 'windows_package'
  # cargo-wix is built from crates.io with its lockfile, with the key emptied:
  # the pinned install-action has no cargo-wix entry and its binstall fallback
  # needs `unzip`, which the windows-latest image stopped shipping.
  wix = step.call(package, 'Install cargo-wix')
  check.call(wix['run'].to_s.strip == 'cargo install --locked cargo-wix --version 0.3.9' && wix.fetch('env', {})['BREEZ_API_KEY'] == '',
    prefix + 'cargo-wix built from crates.io, locked, without the key')
  check.call(jobs.fetch(package).fetch('steps').none? { |s| s.fetch('with', {})['tool'].to_s.include?('cargo-wix') },
    prefix + 'cargo-wix not installed through install-action')
  order.call(package, ['Install cargo-wix', 'Package Windows MSI'], 'cargo-wix installed before packaging')
  order.call(package, ['Download signed Windows executables', 'Verify executable signatures before packaging', 'Package Windows MSI',
    'Upload unsigned Windows MSI'], 'package verifies signed payload before packaging')
  pre_package = step.call(package, 'Verify executable signatures before packaging')['run']
  EXECUTABLES.each { |exe| check.call(pre_package.include?("target/minimal/#{exe}"), prefix + "unverified #{exe} before packaging") }
  check.call(pre_package.index('Assert-WindowsStagedFiles') < pre_package.index('Assert-WindowsSignature'), prefix + 'package exact payload')

  final = workflow == 'releases' ? 'Stage Windows MSI' : 'Upload Windows artifact'
  order.call('windows_verify', ['Download signed Windows MSI', 'Verify MSI signature before extraction', 'Install Rust',
    'Verify Spark bridge is in the MSI', 'Re-verify MSI before staging', final], 'verify/extract/test/re-verify/stage order')
  check.call(jobs.fetch('windows_verify').fetch('steps').last['name'] == final, prefix + 'nothing runs after staging')
  extracted = step.call('windows_verify', 'Verify Spark bridge is in the MSI')['run']
  check.call(extracted.index('Assert-WindowsMsiPayload') < extracted.index('cargo test'), prefix + 'execute before verifying extracted payload')
  first_verify = step.call('windows_verify', 'Verify MSI signature before extraction')['run']
  check.call(first_verify.include?("Assert-WindowsStagedFiles -Root windows-verify") && first_verify.include?("Assert-WindowsSignature -Paths \"windows-verify/#{msi_name}\""),
    prefix + 'verify downloaded MSI before extraction')
  check.call(step.call('windows_verify', 'Re-verify MSI before staging')['run'].include?("Assert-WindowsSignature -Paths \"windows-verify/#{msi_name}\""),
    prefix + 're-verify staged MSI')
  staged = step.call('windows_verify', final).fetch('with')
  check.call(staged['path'] == 'windows-verify/coincube-desktop-${{ env.COINCUBE_VERSION }}-${{ env.WINDOWS_TARGET }}.msi', prefix + 'staged MSI path')
  expected_name = workflow == 'releases' ? 'release-${{ env.WINDOWS_TARGET }}' : 'coincube-desktop-nightly-${{ env.BUILD_TAG }}-${{ env.WINDOWS_TARGET }}'
  check.call(staged['name'] == expected_name, prefix + 'staged artifact name')

  # The Breez API key ships as a file beside coincube.exe, never inside an
  # executable: built with the key emptied, written after the signed-payload
  # check, checked again in the extracted MSI.
  build_env = step.call('windows_build', 'Build Windows binaries').fetch('env', {})
  check.call(build_env.key?('BREEZ_API_KEY') && build_env['BREEZ_API_KEY'] == '', prefix + 'Windows binaries must build without BREEZ_API_KEY')
  order.call(package, ['Verify executable signatures before packaging', 'Write Breez API key file', 'Package Windows MSI'],
    'key file written after the payload check and before packaging')
  key_write = step.call(package, 'Write Breez API key file')['run']
  check.call(key_write.include?(%q(printf '%s\n' "$BREEZ_API_KEY" > target/minimal/breez-api-key)) && !key_write.include?('${{') &&
    key_write.include?('check_release_key_file.py --dir target/minimal breez-api-key'), prefix + 'key file written (from the shell variable) and checked')

  # The secret is on the jobs that check or write the key file, and on no
  # other: never at workflow level, never in a signing job.
  key_jobs = workflow == 'releases' ? %w[preflight_breez_key release windows_package windows_verify] : %w[build windows_package windows_verify]
  check.call(!data.fetch('env', {}).key?('BREEZ_API_KEY'), prefix + 'BREEZ_API_KEY must not be set at workflow level')
  jobs.each do |name, job|
    has_key = job.fetch('env', {})['BREEZ_API_KEY'] == '${{ secrets.BREEZ_API_KEY }}'
    check.call(has_key == key_jobs.include?(name), prefix + "BREEZ_API_KEY scope on #{name}")
  end
  # ...and nowhere else, under any name or in any step's env.
  raw = File.read(File.join(root, '.github/workflows', "#{workflow}.yml"))
  check.call(raw.scan('secrets.BREEZ_API_KEY').length == key_jobs.length, prefix + 'secrets.BREEZ_API_KEY used only by the key jobs')
  check.call(extracted.include?('check_release_key_file.py --dir $gui.DirectoryName breez-api-key'), prefix + 'key file checked in the extracted MSI')

  if workflow == 'releases'
    # A manual run gets no Breez key: every job but the refusal runs on a
    # push only, and the refusal runs on anything else.
    refuse = jobs.fetch('refuse_manual_run')
    check.call(refuse['if'] == "github.event_name != 'push'" && refuse.fetch('steps').last['run'].include?('exit 1'),
      'releases: manual runs must be refused')

    # A tag push with an empty or placeholder BREEZ_API_KEY must fail before
    # building or reaching the Windows signing approval gate.
    preflight = jobs.fetch('preflight_breez_key')
    check.call(preflight['if'] == expected_guard, 'releases: preflight_breez_key must guard on a version tag push')
    check.call(preflight.fetch('permissions') == { 'contents' => 'read' }, 'releases: preflight_breez_key must be read-only')
    preflight_steps = preflight.fetch('steps')
    check.call(preflight_steps.first.fetch('uses', '').start_with?('actions/checkout@') && preflight_steps.first['uses'].match?(PINNED),
      'releases: preflight_breez_key must use pinned checkout')
    preflight_run = preflight_steps.last.fetch('run')
    check.call(preflight_run.include?('check_release_key_file.py --check-env') && !preflight_run.include?('${{'),
      'releases: preflight_breez_key must validate BREEZ_API_KEY via check_release_key_file.py --check-env')
    check.call(jobs.fetch('release')['needs'] == 'preflight_breez_key', 'releases: release must wait for preflight_breez_key')
    check.call(jobs.fetch('windows_build')['needs'] == 'preflight_breez_key', 'releases: windows_build must wait for preflight_breez_key')
    push_only = ->(guard) {
      guard.end_with?(" && github.event_name == 'push'") && !guard.include?('||') && !guard.include?('workflow_dispatch')
    }
    jobs.each do |name, job|
      next if name == 'refuse_manual_run'
      guard = job['if'].to_s
      if job.key?('needs')
        # Skipped with what it needs, unless its own `if` overrides that.
        check.call(guard.empty? || (push_only.call(guard) && guard !~ /always\(|failure\(|cancelled\(/),
          "releases: #{name} must run on a tag push only")
      else
        check.call(push_only.call(guard), "releases: #{name} must run on a tag push only")
      end
    end

    checksums = jobs.fetch('checksums')
    check.call(checksums.fetch('needs') == %w[release windows_sign_msi windows_verify], 'checksums must wait for verified Windows MSI')
    names = checksums.fetch('steps').map { |s| s['name'] }
    bind = names.index('Require the signed Windows MSI')
    check.call(bind && names.index('Download staged platform artifacts') < bind && bind < names.index('Generate checksums file'),
      'checksums must check the MSI digest before hashing the bundle')
    bound = checksums.fetch('steps')[bind]
    check.call(bound.fetch('env')['EXPECTED_DIGEST'] == '${{ needs.windows_sign_msi.outputs.signed_msi }}' &&
      bound['run'].include?('[ -z "$EXPECTED_DIGEST" ]'), 'checksums MSI digest source')
  end
end

# Advertised shortcuts need an MSI Icon entry with the target's extension;
# Windows cannot discover the executable's embedded icon through the shortcut.
begin
  wix = REXML::Document.new(File.read(File.join(root, 'contrib/release/wix/main.wxs')))
rescue REXML::ParseException => e
  abort "main.wxs: invalid XML: #{e.message}"
end
ns = { 'wix' => 'http://schemas.microsoft.com/wix/2006/wi' }
check.call(REXML::XPath.first(wix, '/wix:Wix/wix:Product', ns), 'main.wxs: missing WiX Product')
shortcut = REXML::XPath.first(wix, '//wix:Shortcut[@Id="StartMenuShortcut"]', ns)
check.call(shortcut, 'main.wxs: missing StartMenuShortcut')
icon_id = shortcut.attributes['Icon']
check.call(icon_id && !icon_id.empty?, 'main.wxs: StartMenuShortcut must reference an Icon')
icons = REXML::XPath.match(wix, '/wix:Wix/wix:Product/wix:Icon', ns)
icon = icons.find { |entry| entry.attributes['Id'] == icon_id }
check.call(icon, 'main.wxs: StartMenuShortcut references a missing Icon')
check.call(icon_id.end_with?('.exe'), 'main.wxs: StartMenuShortcut Icon Id must end in .exe')
source = icon.attributes['SourceFile'].to_s
check.call(source.start_with?('$(var.CargoTargetBinDir)'), 'main.wxs: StartMenuShortcut Icon must use CargoTargetBinDir')
check.call(source.end_with?('\\coincube.exe'), 'main.wxs: StartMenuShortcut Icon must come from coincube.exe')
arp_icon = REXML::XPath.first(wix, '/wix:Wix/wix:Product/wix:Property[@Id="ARPPRODUCTICON"]', ns)
check.call(arp_icon && arp_icon.attributes['Value'] == 'AppIcon', 'main.wxs: ARPPRODUCTICON must remain AppIcon')
check.call(icons.any? { |entry| entry.attributes['Id'] == 'AppIcon' }, 'main.wxs: missing AppIcon')

# The key file installs into the same directory as coincube.exe, under the
# exact name the gui looks for, and the Feature installs it.
gui_exe = REXML::XPath.first(wix, '//wix:File[@Name="coincube.exe"]', ns)
key_file = REXML::XPath.first(wix, '//wix:File[@Name="breez-api-key"]', ns)
check.call(key_file, 'main.wxs: missing breez-api-key File')
check.call(key_file.parent.parent == gui_exe.parent.parent, 'main.wxs: breez-api-key must install beside coincube.exe')
check.call(key_file.attributes['Source'] == '$(var.CargoTargetBinDir)\\breez-api-key', 'main.wxs: breez-api-key Source')
key_component = key_file.parent.attributes['Id']
check.call(REXML::XPath.first(wix, "//wix:Feature/wix:ComponentRef[@Id='#{key_component}']", ns), 'main.wxs: Feature must install breez-api-key')

# Linux and macOS, in releases and nightly alike: built without the key,
# which goes into the tarball, or into Contents/Resources before signing and
# is checked before notarization.
{ 'releases' => 'release', 'nightly' => 'build' }.each do |workflow, job_name|
  prefix = "#{workflow}: "
  steps = YAML.load_file(File.join(root, '.github/workflows', "#{workflow}.yml")).fetch('jobs').fetch(job_name).fetch('steps')
  mac = ->(name) { steps.find { |s| s['name'] == name } or abort("#{workflow}: #{job_name} lacks #{name}") }
  mac_names = steps.map { |s| s['name'] }
  # Whole lines, so a commented-out or `|| true` check does not pass.
  has_line = ->(run, line) { run.to_s.lines.map(&:strip).include?(line) }
  linux_build = mac.call('Build Linux binaries')
  check.call(linux_build.fetch('env', {})['BREEZ_API_KEY'] == '', prefix + 'Linux binaries must build without BREEZ_API_KEY')
  if workflow == 'nightly'
    # The release leg writes and checks the key in contrib/release/linux/package.sh.
    package_step = mac.call('Package Linux archive')
    linux_package = package_step['run']
    write = %q(printf '%s\n' "$BREEZ_API_KEY" > "$stage/breez-api-key")
    check_line = 'python3 contrib/check_release_key_file.py "$stage.tar.gz" "$stage"'
    lines = linux_package.lines.map(&:strip)
    at = [write, 'tar czf "$stage.tar.gz" "$stage"', check_line].map { |line| lines.index(line) }
    check.call(package_step['if'] == "matrix.platform == 'linux'" && at.none?(&:nil?) && at == at.sort &&
      !linux_package.include?('${{ secrets'), prefix + 'Linux key file written into the tarball and checked')
    upload = mac.call('Upload Linux artifact')
    check.call(upload['if'] == "matrix.platform == 'linux'" && upload.fetch('with')['path'] == '${{ env.STAGE }}.tar.gz',
      prefix + 'the checked tarball is the one uploaded')
    signed_tests = mac.call('Run signed device_secret tests')
    check.call(signed_tests.fetch('env', {})['BREEZ_API_KEY'] == '', prefix + 'signed device_secret tests must build without BREEZ_API_KEY')
  end
  mac_build = mac.call('Build Coincube (macOS ${{ matrix.arch }})')
  check.call(mac_build.fetch('env', {}).key?('BREEZ_API_KEY') && mac_build['env']['BREEZ_API_KEY'] == '', prefix + 'macOS binaries must build without BREEZ_API_KEY')
  assemble = mac.call('Assemble .app bundle')['run']
  check.call(has_line.call(assemble, %q(printf '%s\n' "$BREEZ_API_KEY" > COINCUBE.app/Contents/Resources/breez-api-key)) && !assemble.include?('${{ env.BREEZ') && !assemble.include?('${{ secrets'),
    prefix + 'macOS key file in Contents/Resources, from the shell variable')
  key_step = mac.call('Verify Breez key file is bundled (macOS)')
  check.call(key_step['if'] == "matrix.platform == 'macos'", prefix + 'macOS key check runs on the macOS legs')
  check.call(has_line.call(key_step['run'], 'python3 contrib/check_release_key_file.py --dir COINCUBE.app Contents/Resources/breez-api-key'), prefix + 'macOS key file check')
  positions = ['Assemble .app bundle', 'Sign macOS app', 'Verify Breez key file is bundled (macOS)', 'Notarize and staple app'].map { |n| mac_names.index(n) }
  check.call(positions.none?(&:nil?) && positions == positions.sort, prefix + 'macOS key file placed before signing, checked before notarization')
end

puts "PASS: #{checks} Windows workflow checks"
