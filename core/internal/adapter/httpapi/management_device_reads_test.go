package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"meshtransit.net/core/internal/domain/node/inventory"
)

// The bearer API answers the Console's Device reads in the same shape; the
// per-row status stays a Console read.
func TestManagementHandlerServesDeviceReads(t *testing.T) {
	t.Parallel()
	_, fixture := browserManagementTestOptions(t)
	scope, _ := parseDeviceInventoryPath(httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		deviceInventoryTestPath(), nil))
	reader := &inventoryTestReader{scope: scope, devices: []inventory.Device{inventoryTestDevice(t)},
		record: inventory.Record{Scope: scope, Device: inventoryTestDevice(t), Found: true,
			WorkspaceCode: "000000000101", NetworkCode: "000000000201"}}
	service, err := inventory.NewService(reader, fixture)
	if err != nil {
		t.Fatal(err)
	}
	options := validManagementHandlerOptions(t)
	options.DeviceInventory = service
	handler, err := NewManagementHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, bearerAPIKeyRequest(t, http.MethodGet, path, ""))
		return response
	}
	const dnsName = `"dns_name":"laptop.000000000101.000000000201.mesh.internal"`
	for _, path := range []string{deviceInventoryTestPath() + "?page_size=1", deviceInventoryTestPath() +
		"/" + inventoryTestDevice(t).ID().String()} {
		response := read(path)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), dnsName) ||
			response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s = %d %s", path, response.Code, response.Body)
		}
	}
	readsBefore := reader.reads
	if response := read(deviceInventoryTestPath() + "?include=status"); response.Code != http.StatusBadRequest ||
		reader.reads != readsBefore {
		t.Fatalf("bearer status read = %d (reads %d)", response.Code, reader.reads-readsBefore)
	}
	reader.err = inventory.ErrForbidden
	if response := read(deviceInventoryTestPath()); response.Code != http.StatusForbidden ||
		strings.Contains(response.Body.String(), "laptop") {
		t.Fatalf("denied bearer inventory = %d %s", response.Code, response.Body)
	}
	unavailable, err := NewManagementHandler(validManagementHandlerOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	unavailable.ServeHTTP(response, bearerAPIKeyRequest(t, http.MethodGet, deviceInventoryTestPath(), ""))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("Device reads without inventory = %d", response.Code)
	}
}
