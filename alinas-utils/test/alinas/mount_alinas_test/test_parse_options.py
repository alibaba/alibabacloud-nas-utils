#
# Copyright 2020-2021 Alibaba Group Holding Limited
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import mount_alinas


def test_parse_options_flags_and_values():
    assert {'foo': None, 'bar': 'baz', 'quux': None} == mount_alinas.parse_options('foo,bar=baz,quux')


def test_parse_options_quoted_value_with_commas():
    options = mount_alinas.parse_options('rw,tls_ciphers="a,b,c",vers=4.0')

    assert {'rw': None, 'tls_ciphers': 'a,b,c', 'vers': '4.0'} == options


def test_parse_options_single_quoted_value_with_commas():
    assert {'tls_ciphers': 'a,b,c'} == mount_alinas.parse_options("tls_ciphers='a,b,c'")


def test_parse_options_quoted_whole_option_not_honored():
    # Only a quote wrapping the value is honored, not one wrapping the whole option
    assert {'"tls_ciphers': 'a', 'b': None, 'c"': None} == mount_alinas.parse_options('"tls_ciphers=a,b,c"')


def test_parse_options_quote_inside_value_not_honored():
    # A quote that does not start the value is an ordinary character, commas still split
    assert {'foo': 'a"b', 'c': None} == mount_alinas.parse_options('foo=a"b,c')


def test_parse_options_quoted_value_with_equal_sign():
    assert {'foo': 'a=1,b=2'} == mount_alinas.parse_options('foo="a=1,b=2"')


def test_parse_options_quoted_value_without_comma():
    assert {'foo': 'bar', 'rw': None} == mount_alinas.parse_options('foo="bar",rw')


def test_parse_options_keeps_unpaired_quote():
    # Only paired quotes wrapping the value are stripped
    assert {'foo': 'a"b'} == mount_alinas.parse_options('foo=a"b')
    assert {'rw': None, 'foo': '"a,b'} == mount_alinas.parse_options('rw,foo="a,b')
