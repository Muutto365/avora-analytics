defmodule Avora.TenantTokenTest do
  # Fork addition. The tenant of a verified tenant-realm token is the
  # `tenant_id` attribute of its single Organization (Loimi 0171045b),
  # never the Organization's id or alias. These cases mirror
  # Muutto365/avora packages/iam-client/tests/test_tenant.py one for one.
  use ExUnit.Case, async: true

  alias Avora.TenantToken

  @tenant "3b0c4d1e-7f2a-4c8b-9d6e-1a2b3c4d5e6f"
  @org_id "9e8d7c6b-5a49-4382-a1b0-c9d8e7f6a5b4"
  @other "0f1e2d3c-4b5a-4697-8877-665544332211"
  @binding %{mode: :organization}
  @extra %{"modules" => ["sites"], "signer_user_id" => [@other], "groups" => ["/admins"]}
  @two %{"a" => %{"tenant_id" => [@tenant]}, "b" => %{"tenant_id" => [@other]}}

  defp org(org_alias \\ "acme", entry),
    do: %{"organization" => %{org_alias => Map.merge(%{"id" => @org_id}, entry)}}

  defp tenant(claims), do: TenantToken.tenant_from_claims(@binding, claims)

  test "the tenant is the tenant_id attribute" do
    assert tenant(org(%{"tenant_id" => [@tenant]})) == {:ok, @tenant}
  end

  test "the attribute wins over an alias that differs" do
    assert tenant(org(@other, %{"tenant_id" => [@tenant]})) == {:ok, @tenant}
  end

  test "other attributes and keys in the entry are ignored" do
    assert tenant(org(Map.put(@extra, "tenant_id", [@tenant]))) == {:ok, @tenant}
  end

  test "a fixed binding is unchanged" do
    assert TenantToken.tenant_from_claims(%{mode: {:fixed, @other}}, %{}) == {:ok, @other}
  end

  # {name, the `organization` claim's value; :absent for no claim}
  refusals = [
    {"no organization claim", :absent},
    {"null", nil},
    {"empty map", %{}},
    {"empty list", []},
    {"alias list", [@tenant]},
    {"a string", "acme"},
    {"two organizations", @two},
    {"null entry", %{"acme" => nil}},
    {"list entry", %{"acme" => [@tenant]}},
    {"alias is a UUID, attribute missing", %{@tenant => %{"id" => @org_id}}},
    {"only an id", %{"acme" => %{"id" => @tenant}}},
    {"null attribute", %{"acme" => %{"tenant_id" => nil}}},
    {"attribute not a list", %{"acme" => %{"tenant_id" => @tenant}}},
    {"no value", %{"acme" => %{"tenant_id" => []}}},
    {"two values", %{"acme" => %{"tenant_id" => [@tenant, @other]}}},
    {"the same value twice", %{"acme" => %{"tenant_id" => [@tenant, @tenant]}}},
    {"not a string", %{"acme" => %{"tenant_id" => [42]}}},
    {"not a UUID", %{"acme" => %{"tenant_id" => ["not-a-uuid"]}}},
    {"empty string", %{"acme" => %{"tenant_id" => [""]}}},
    {"upper case", %{"acme" => %{"tenant_id" => [String.upcase(@tenant)]}}},
    {"no hyphens", %{"acme" => %{"tenant_id" => [String.replace(@tenant, "-", "")]}}},
    {"braces", %{"acme" => %{"tenant_id" => ["{" <> @tenant <> "}"]}}},
    {"urn", %{"acme" => %{"tenant_id" => ["urn:uuid:" <> @tenant]}}},
    {"whitespace", %{"acme" => %{"tenant_id" => [" " <> @tenant]}}}
  ]

  for {name, value} <- refusals do
    @value value
    test "refuses: #{name}" do
      claims = if @value == :absent, do: %{}, else: %{"organization" => @value}
      assert tenant(claims) == {:error, :invalid_token}
    end
  end
end
