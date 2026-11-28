package httpapi

import (
	"context"
	"errors"
	"net/http"

	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/node"
	"meshtransit.net/core/internal/domain/publicid"
)

const (
	deviceInventoryReadOperation = "device_inventory_read"
	deviceReadOperation          = "device_read"
)

var deviceInventoryUnavailable = managementError{Status: http.StatusServiceUnavailable,
	Code: "device_inventory_unavailable", Message: "Device inventory is temporarily unavailable", Retryable: true}

// deviceReadPath is a bearer read of a Network's Devices: the list (with
// page_size, page_token, q and state) or one Device.
type deviceReadPath struct {
	scope    network.Scope
	deviceID node.ID
	item     bool
}

// parseDeviceReadPath matches the Console's two Device reads for the bearer
// API: GET .../devices and GET .../devices/{device_id}.
func parseDeviceReadPath(request *http.Request) (deviceReadPath, bool) {
	if scope, ok := parseDeviceInventoryPath(request); ok {
		return deviceReadPath{scope: scope}, true
	}
	if scope, deviceID, ok := parseDeviceItemPath(request); ok {
		return deviceReadPath{scope: scope, deviceID: deviceID, item: true}, true
	}
	return deviceReadPath{}, false
}

func (path deviceReadPath) operation() string {
	if path.item {
		return deviceReadOperation
	}
	return deviceInventoryReadOperation
}

func (handler *ManagementHandler) handleDeviceReads(ctx context.Context, response http.ResponseWriter,
	request *http.Request, correlationID publicid.ID, path deviceReadPath, session accountsession.Session) string {
	fail := func(failure managementError) string {
		writeManagementError(ctx, handler.logger, response, correlationID, failure)
		return failure.Code
	}
	response.Header().Set("Cache-Control", "no-store")
	if nilContinuationDependency(handler.deviceInventory) {
		return fail(deviceInventoryUnavailable)
	}
	if path.item {
		record, err := handler.deviceInventory.Get(ctx, session, path.scope, path.deviceID)
		if err != nil {
			return fail(classifyDeviceInventoryError(err))
		}
		envelope, err := deviceRecordData(record, path.scope, handler.dnsSuffix, correlationID.String())
		if err != nil {
			return fail(internalManagementError())
		}
		writeManagementJSON(ctx, handler.logger, response, http.StatusOK, envelope)
		return "success"
	}
	// The per-row status the Console asks for stays a Console read.
	query, withStatus, err := parseDeviceInventoryRequest(request.URL.RawQuery, path.scope)
	if err != nil || withStatus {
		return fail(*invalidManagementRequest())
	}
	page, err := handler.deviceInventory.List(ctx, session, path.scope, query)
	if err != nil {
		return fail(classifyDeviceInventoryError(err))
	}
	data, next, err := deviceInventoryPageData(page, path.scope, query, handler.dnsSuffix)
	if err != nil && !errors.Is(err, errDeviceInventoryToken) {
		return fail(internalManagementError())
	}
	if err != nil {
		return fail(deviceInventoryUnavailable)
	}
	writeManagementJSON(ctx, handler.logger, response, http.StatusOK,
		deviceInventoryEnvelope{Data: data, NextPageToken: next, CorrelationID: correlationID.String()})
	return "success"
}
