"""Small output/source contracts, without repeating full schemas in tools/list."""
from __future__ import annotations


def output_contract(name):
    result = {'pagination_path':'pagination','continuation_path':'pagination.next_call',
              'items_path':'data.items','summary_path':'summary',
              'note':'Canonical text/structured mode. Legacy/direct Python results may differ.'}
    if name == 'describe_tool':
        result.update(items_path=None,tool_path='data.tool',input_schema_path='data.tool.input_schema')
    elif name == 'get_file_triage':
        result.update(items_path='data.items when section=strings or findings',
            sections={'strings':{'selector':{'section':'strings'},'legacy_path':'data.strings.strings'},
                      'findings':{'selector':{'section':'findings'},'legacy_path':'data.findings'}},
            example_arguments={'job_id':'JOB_ID','section':'strings','strings_page_size':25})
    elif name == 'memory_jobs_list':
        result['history_scope']='Most recent jobs up to limit, not exhaustive history'
    if name.startswith('pcap_') or name in ('file_read','file_search_content','filesystem_preview_hex'):
        result['source_alternatives']=[['evidence_id','entry_id'],['case_id','item_id']]
        result['source_rule']='Exactly one complete pair; file tools require filesystem entries, not a raw memory evidence ID.'
    if name == 'pcap_follow_stream':
        result['selector_alternatives']=[['number'],['session_id']]
        result['items_path']='data.directions'
        result['binary_continuation_path']='data.directions[*].next_call'
    if name in ('query_start','query_status','query_cancel','query_resume'):
        result.update(items_path=None,job_path='data.job')
    if name == 'asset_assertion_add':
        result.update(items_path=None,assertion_path='data.assertion_id')
    return result


def invocation(name, arguments):
    return {'tool_name':'invoke_tool','arguments':{'tool_name':name,'arguments':arguments}}
