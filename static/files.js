// Envia partes de até 2 MB para respeitar o limite de corpo das funções Vercel.
document.querySelectorAll('form').forEach(form=>{
 const input=form.querySelector('input[type=file]'); if(!input)return;
 form.addEventListener('submit',async event=>{
  if(!input.files.length)return; event.preventDefault();
  const button=form.querySelector('button'); const old=button.textContent;
  const files=[...input.files];
  if(files.length>5||files.some(f=>f.size>10*1024*1024)){alert('Até 5 arquivos, com no máximo 10 MB cada.');return;}
  button.disabled=true;button.textContent='Enviando comprovantes…';
  form.querySelectorAll('[name=upload_token]').forEach(el=>el.remove());
  try{
   for(const file of files){
    const token=Array.from(crypto.getRandomValues(new Uint8Array(24)),b=>b.toString(16).padStart(2,'0')).join('');
    for(let offset=0,part=0;offset<file.size;offset+=2097152,part++){
     const body=new FormData();body.set('csrf',form.querySelector('[name=csrf]').value);body.set('token',token);body.set('part',part);body.set('file',file.slice(offset,offset+2097152),file.name);
     const response=await fetch('/upload',{method:'POST',body});if(!response.ok)throw Error('Não foi possível enviar. Recarregue e tente novamente.');
    }
    const hidden=document.createElement('input');hidden.type='hidden';hidden.name='upload_token';hidden.value=token;form.append(hidden);
   }
   input.value='';HTMLFormElement.prototype.submit.call(form);
  }catch(error){alert(error.message);button.disabled=false;button.textContent=old;}
 });
});
const download=document.querySelector('[data-download]');
if(download)download.addEventListener('click',async()=>{
 download.disabled=true;
 try{
  const parts=[];let total=1;
  for(let part=0;part<total;part++){const r=await fetch('/comprovante/'+download.dataset.download+'?chunk='+part);if(!r.ok)throw Error('Download não autorizado ou indisponível.');total=Number(r.headers.get('X-Parts'));parts.push(await r.blob());}
  const url=URL.createObjectURL(new Blob(parts));const a=document.createElement('a');a.href=url;a.download=download.dataset.filename;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
 }catch(e){alert(e.message);}finally{download.disabled=false;}
});
