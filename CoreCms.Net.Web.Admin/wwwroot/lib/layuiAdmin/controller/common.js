/** layuiAdmin.pro-v1.7.0 LPPL License */
; layui.define(function (exports) {
    var admin = layui.admin;
    var setter = layui.setter;
    var loggingOut = false;

    admin.events.logout = function () {
        if (loggingOut) return;
        var authorization = layui.data(setter.tableName)[setter.request.tokenName];
        if (!authorization) {
            admin.exit();
            return;
        }

        function finish(sessionEnded) {
            if (layui.data(setter.tableName)[setter.request.tokenName] !== authorization) return;
            if (sessionEnded) {
                admin.exit();
            } else {
                layui.layer.msg('服务端退出未确认，请重试。');
            }
        }

        loggingOut = true;
        layui.$.ajax({
            url: setter.apiUrl + 'api/login/logout',
            type: 'POST',
            headers: { Authorization: authorization },
            dataType: 'json',
            timeout: 10000
        }).done(function (response) {
            finish(response && response.code === 0 && response.data && response.data.sessionEnded === true);
        }).fail(function (request) {
            finish(request.status === 401 && request.responseJSON && request.responseJSON.sessionEnded === true);
        }).always(function () {
            loggingOut = false;
        });
    };
    exports('common', {});
});