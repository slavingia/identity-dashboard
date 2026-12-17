require 'rails_helper'

feature 'Official government banner' do
  scenario 'shows by default' do
    visit root_path

    expect(page).to have_css('.usa-banner')
    expect(page).to have_content('An official website of the United States government')
  end

  context 'with official_banner_enabled off' do
    before do
      allow(IdentityConfig.store).to receive(:official_banner_enabled).and_return(false)
    end

    scenario 'is left out, and the navigation still shows' do
      visit root_path

      expect(page).to have_css('header nav, header .usa-nav, header .usa-header')
      expect(page).to_not have_css('.usa-banner')
      expect(page).to_not have_content('An official website of the United States government')
    end
  end
end
