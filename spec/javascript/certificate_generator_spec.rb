require 'spec_helper'
require 'json'
require 'open3'
require 'openssl'
require 'time'

# The portal has no JavaScript test runner. This runs the generator in Node, which has the same
# Web Crypto a browser has, and reads what it makes with the library the portal reads it with.
RSpec.describe 'app/javascript/certificate_generator.js' do
  let(:root) { File.expand_path('../..', __dir__) }
  let(:common_name) { 'Benefits Portal' }
  let(:now) { Time.utc(2026, 12, 19, 10, 0, 0) }
  let(:days) { 365 }
  let(:pair) { create_certificate(common_name:, now:, days:) }
  let(:certificate) { OpenSSL::X509::Certificate.new(pair.fetch('certificate')) }
  let(:private_key) { OpenSSL::PKey.read(pair.fetch('privateKey')) }

  def create_certificate(common_name:, now:, days:)
    script = <<~JS
      const { createCertificate } = require('./app/javascript/certificate_generator');
      const options = JSON.parse(process.argv[1]);
      options.now = new Date(options.now);
      createCertificate(options).then((pair) => process.stdout.write(JSON.stringify(pair)));
    JS
    options = { commonName: common_name, now: now.iso8601, days: }.to_json
    out, err, status = Open3.capture3(
      { 'NODE_ENV' => 'test' }, 'node', '-r', '@babel/register', '-e', script, options,
      chdir: root
    )
    raise "node could not make a certificate: #{err}" unless status.success?

    JSON.parse(out)
  end

  def common_name_of(name)
    name.to_a.find { |field, _value, _type| field == 'CN' }[1].dup.force_encoding('UTF-8')
  end

  # How the two dates are written. X.509 wants two-digit years (UTCTime) until 2049 and four-digit
  # years (GeneralizedTime) from 2050.
  def date_types(certificate)
    to_be_signed = OpenSSL::ASN1.decode(certificate.to_der).value.first
    to_be_signed.value[4].value.map(&:class)
  end

  it 'makes a PEM certificate that is signed with its own key and named as asked' do
    expect(pair.fetch('certificate')).to start_with("-----BEGIN CERTIFICATE-----\n")
    expect(certificate.verify(certificate.public_key)).to be(true)
    expect(certificate.issuer.to_der).to eq(certificate.subject.to_der)
    expect(common_name_of(certificate.subject)).to eq(common_name)
  end

  it 'makes the 2048-bit private key that goes with the certificate' do
    expect(pair.fetch('privateKey')).to start_with("-----BEGIN PRIVATE KEY-----\n")
    expect(private_key.n.num_bits).to eq(2048)
    expect(private_key.public_key.to_der).to eq(certificate.public_key.to_der)
  end

  it 'lasts for the days asked, starting now' do
    expect(certificate.not_before).to eq(now)
    expect(certificate.not_after).to eq(now + (days * 86_400))
    expect(date_types(certificate)).to eq([OpenSSL::ASN1::UTCTime, OpenSSL::ASN1::UTCTime])
  end

  it 'gives each certificate its own positive serial number' do
    other = OpenSSL::X509::Certificate.new(
      create_certificate(common_name:, now:, days:).fetch('certificate'),
    )

    expect(certificate.serial).to be > 0
    expect(other.serial).to be > 0
    expect(other.serial).to_not eq(certificate.serial)
  end

  context 'with a name longer than a certificate allows, and an end date after 2049' do
    let(:common_name) { "Département des véhicules à moteur #{'x' * 100}" }
    let(:days) { 365 * 30 }

    it 'shortens the name to 64 characters and still makes a certificate that can be read' do
      expect(common_name_of(certificate.subject)).to eq(common_name[0, 64])
      expect(certificate.not_after.year).to eq(2056)
      expect(date_types(certificate)).to eq(
        [OpenSSL::ASN1::UTCTime, OpenSSL::ASN1::GeneralizedTime],
      )
      expect(certificate.verify(certificate.public_key)).to be(true)
    end
  end
end
