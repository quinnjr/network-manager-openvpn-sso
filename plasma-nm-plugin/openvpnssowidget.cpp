// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Joseph R. Quinn

#include "openvpnssowidget.h"
#include "ui_openvpnsso.h"

#include <QFile>
#include <KLocalizedString>

OpenVpnSsoSettingWidget::OpenVpnSsoSettingWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent)
    : SettingWidget(setting, parent)
    , m_ui(new Ui::OpenVpnSsoWidget)
    , m_setting(setting)
{
    m_ui->setupUi(this);

    // Set up the config file filter
    m_ui->configPath->setNameFilter(i18n("OpenVPN config (*.ovpn *.conf);;All files (*)"));

    // Populate protocol combo box
    m_ui->protocol->addItem(i18n("Automatic"), QString());
    m_ui->protocol->addItem(QStringLiteral("UDP"), QStringLiteral("udp"));
    m_ui->protocol->addItem(QStringLiteral("TCP"), QStringLiteral("tcp"));

    // Connect validity signals
    connect(m_ui->configPath, &KUrlRequester::textChanged, this, &OpenVpnSsoSettingWidget::slotWidgetChanged);

    if (setting && !setting->isNull()) {
        loadConfig(setting);
    }

    watchChangedSetting();
}

OpenVpnSsoSettingWidget::~OpenVpnSsoSettingWidget()
{
    delete m_ui;
}

void OpenVpnSsoSettingWidget::loadConfig(const NetworkManager::Setting::Ptr &setting)
{
    auto vpnSetting = setting.staticCast<NetworkManager::VpnSetting>();
    const NMStringMap data = vpnSetting->data();
    m_data = data;
    m_secrets = vpnSetting->secrets();

    // Config file path
    const QString configPath = data.value(QStringLiteral("config"));
    if (!configPath.isEmpty()) {
        m_ui->configPath->setUrl(QUrl::fromLocalFile(configPath));
    }

    // VPN account username
    m_ui->username->setText(data.value(QStringLiteral("username")));

    // Gateway / remote override
    const QString remote = data.value(QStringLiteral("remote"));
    if (!remote.isEmpty()) {
        m_ui->gateway->setText(remote);
    }

    // Port override
    const QString port = data.value(QStringLiteral("port"));
    if (!port.isEmpty()) {
        m_ui->port->setValue(port.toInt());
    }

    // Protocol
    const QString proto = data.value(QStringLiteral("proto"));
    const int protoIndex = m_ui->protocol->findData(proto);
    if (protoIndex >= 0) {
        m_ui->protocol->setCurrentIndex(protoIndex);
    }
}

QVariantMap OpenVpnSsoSettingWidget::setting() const
{
    // Start from the loaded data so that settings this editor doesn't show
    // survive saving; replace the ones it does show.
    NMStringMap data = m_data;
    for (const auto &key : {QStringLiteral("config"), QStringLiteral("username"), QStringLiteral("remote"), QStringLiteral("port"), QStringLiteral("proto")}) {
        data.remove(key);
    }

    // Config file path
    const QUrl configUrl = m_ui->configPath->url();
    if (configUrl.isValid() && !configUrl.toLocalFile().isEmpty()) {
        data.insert(QStringLiteral("config"), configUrl.toLocalFile());
    }

    // VPN account username (optional). OpenVPN resends it with the session
    // token at every renegotiation; servers that bind the token to the account
    // name end the session if it differs.
    const QString username = m_ui->username->text().trimmed();
    if (!username.isEmpty()) {
        data.insert(QStringLiteral("username"), username);
    }

    // Gateway override (optional): host[:port[:proto]], several separated by commas
    const QString gateway = m_ui->gateway->text().trimmed();
    if (!gateway.isEmpty()) {
        data.insert(QStringLiteral("remote"), gateway);
    }

    // Port override (optional - 0 means automatic)
    const int port = m_ui->port->value();
    if (port > 0) {
        data.insert(QStringLiteral("port"), QString::number(port));
    }

    // Protocol (optional)
    const QString proto = m_ui->protocol->currentData().toString();
    if (!proto.isEmpty()) {
        data.insert(QStringLiteral("proto"), proto);
    }

    NetworkManager::VpnSetting setting;
    setting.setServiceType(QStringLiteral("org.freedesktop.NetworkManager.openvpn-sso"));
    setting.setData(data);
    setting.setSecrets(m_secrets);

    return setting.toMap();
}

bool OpenVpnSsoSettingWidget::isValid() const
{
    const QString configPath = m_ui->configPath->url().toLocalFile();
    if (!configPath.isEmpty()) {
        return QFile::exists(configPath);
    }
    // Without a config file the service builds the OpenVPN options from the
    // individual settings (as imported with nmcli), which need at least a CA.
    return !m_data.value(QStringLiteral("ca")).isEmpty();
}
