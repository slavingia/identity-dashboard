require 'rails_helper'

RSpec.describe 'service_providers/_certificate_generator.html.erb' do
  it 'starts hidden, for JavaScript to show in a browser that can make a certificate' do
    render 'service_providers/certificate_generator'

    expect(rendered).to have_css('.js-cert-generator.display-none')
    expect(rendered).to have_button(t('service_provider_form.cert_generator.button'))
  end

  it 'offers the private key as a download and never as a form field' do
    render 'service_providers/certificate_generator'

    expect(rendered).to have_css('a.js-cert-generator-private-key[download="private.pem"]')
    expect(rendered).to have_css('a.js-cert-generator-certificate[download="public.crt"]')
    expect(rendered).to_not have_css('input, textarea, select')
  end

  it 'passes along the name to put in the certificate' do
    render 'service_providers/certificate_generator', common_name: 'Benefits & Claims'

    expect(rendered).to have_css('.js-cert-generator[data-common-name="Benefits & Claims"]')
  end
end
